"""Collects the pages and scripts the checks look at.

It follows ordinary links on the same site, up to a small page limit. It skips any link
with a query string or a path that suggests an action (log out, delete, and so on), because
some apps wrongly change things in answer to a plain GET.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field
from html.parser import HTMLParser

from wapt.client import Response, SafeClient
from wapt.errors import FetchError, RequestLimitError, ScopeError, SkippedPageError
from wapt.skip import not_opened
from wapt.urls import Url

MAX_SCRIPTS = 40
_ACTION_WORDS = frozenset(
    "logout signout delete remove destroy unsubscribe cancel reset revoke disable approve confirm "
    "purge clear send pay checkout purchase install restart shutdown update create edit out off".split()
)
NOT_A_PAGE = re.compile(r"(?i)\.(png|jpe?g|gif|svg|webp|ico|css|js|mjs|map|json|xml|txt|pdf|zip|gz|mp4|mp3|woff2?)$")
# Files a script loads later: import("./x.js"), from"./x.js", and Vite's "assets/x.js" lists.
_SCRIPT_NAME = re.compile(r"""["'`]((?:\.{0,2}/|assets/)[\w@~./-]{1,200}\.m?js)["'`]""")


def looks_like_action(path: str) -> bool:
    """True if a GET to this path might do something. Such paths are never requested."""
    # Splits /api/deleteUser, /log-out and /users/delete_all into single words.
    words = re.findall(r"[A-Z]?[a-z]+|[A-Z]+", path)
    return any(word.lower() in _ACTION_WORDS for word in words)


class _PageParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[str] = []
        self.scripts: list[str] = []
        self.inline: list[str] = []
        self.policies: list[str] = []
        self.referrer: str | None = None
        self._in_script = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = {name: value or "" for name, value in attrs}
        if tag == "a" and values.get("href"):
            self.links.append(values["href"])
        elif tag == "script":
            self._in_script = not values.get("src")
            if values.get("src"):
                self.scripts.append(values["src"])
            else:
                self.inline.append("")
        elif tag == "link" and values.get("href"):
            rel = values.get("rel", "").lower().split()
            if "modulepreload" in rel or ("preload" in rel and values.get("as") == "script"):
                self.scripts.append(values["href"])
        elif tag == "meta":
            if values.get("http-equiv", "").lower() == "content-security-policy":
                self.policies.append(values.get("content", ""))
            elif values.get("name", "").lower() == "referrer":
                self.referrer = values.get("content", "")

    def handle_endtag(self, tag: str) -> None:
        if tag == "script":
            self._in_script = False

    def handle_data(self, data: str) -> None:
        if self._in_script:
            self.inline[-1] += data


@dataclass(frozen=True)
class Page:
    response: Response
    links: tuple[str, ...] = ()
    scripts: tuple[str, ...] = ()
    inline_scripts: tuple[str, ...] = ()
    meta_policies: tuple[str, ...] = ()
    meta_referrer: str | None = None

    @property
    def url(self) -> Url:
        return self.response.url


def parse_page(response: Response) -> Page:
    parser = _PageParser()
    parser.feed(response.text)
    parser.close()
    return Page(
        response,
        tuple(parser.links),
        tuple(parser.scripts),
        tuple(parser.inline),
        tuple(parser.policies),
        parser.referrer,
    )


@dataclass
class SiteContent:
    start: Page
    pages: list[Page] = field(default_factory=list)
    scripts: list[Response] = field(default_factory=list)
    page_problems: list[str] = field(default_factory=list)
    script_problems: list[str] = field(default_factory=list)
    page_gaps: list[str] = field(default_factory=list)
    script_gaps: list[str] = field(default_factory=list)

    @property
    def good_pages(self) -> list[Page]:
        """Pages that aren't error pages, so a check of them says something about the site."""
        return [page for page in self.pages if page.response.status < 400]

    @property
    def base(self) -> Url:
        """Where the site actually lives, after any redirect from the starting address."""
        return self.start.url.with_path("/")


def _same_site(page: Page, reference: str) -> Url | None:
    try:
        url = page.url.join(reference)
    except (ScopeError, ValueError):
        return None
    return url if url.origin == page.url.origin else None


def collect(
    client: SafeClient, on_step: Callable[[str], None] = lambda text: None, *, scripts: bool = True
) -> SiteContent:
    """Fetch the start page, then linked pages, then their scripts (unless `scripts` is off).

    Errors on the start page are raised, since nothing can be checked without it. Later
    errors are recorded so the checks they affect can say what they missed.
    """
    start = parse_page(client.fetch(client.target))
    site = SiteContent(start, [start])
    if start.response.status in (429,) or start.response.status >= 500:
        raise FetchError(
            "protocol", f"{start.url.display} answered with an error (status {start.response.status})."
        )
    if start.response.status >= 400:
        site.page_problems.append(
            f"The start page answered with status {start.response.status}, so only that error page was seen."
        )
    if skipped := _collect_pages(client, site, on_step):
        site.page_gaps.append(not_opened(skipped))
    if scripts:
        _collect_scripts(client, site, on_step)
    return site


def _collect_pages(client: SafeClient, site: SiteContent, on_step: Callable[[str], None]) -> set[str]:
    """Add the pages to `site`. Returns the ones that were left alone because the owner said so."""
    skipped: set[str] = set()
    seen = {client.target.path, site.start.url.path}
    queue = [site.start]
    most = client.limits.max_pages
    while queue:
        page = queue.pop(0)
        links = {_same_site(page, link) for link in page.links} - {None}
        for url in sorted(links):
            if url.path in seen or url.query or looks_like_action(url.path) or NOT_A_PAGE.search(url.path):
                continue
            if client.skips(url):
                skipped.add(url.path)
                continue
            if len(site.pages) >= most:
                pages = "page was" if most == 1 else f"{most} pages were"
                site.page_gaps.append(f"Only the first {pages} looked at, because that is this scan's limit.")
                return skipped
            seen.add(url.path)
            on_step(f"Reading {url.path}")
            try:
                response = client.fetch(url)
            except SkippedPageError:
                skipped.add(url.path)  # it redirects to a page on the list
                continue
            except ScopeError:
                continue  # the link leads off the site, which is not a problem with the site
            except (FetchError, RequestLimitError) as error:
                site.page_problems.append(str(error))
                continue
            if response.is_html and response.status < 400:
                found = parse_page(response)
                if all(p.url != found.url for p in site.pages):
                    site.pages.append(found)
                    queue.append(found)
    return skipped


def _collect_scripts(client: SafeClient, site: SiteContent, on_step: Callable[[str], None]) -> None:
    """Fetch scripts named in pages, then scripts those scripts mention."""
    declared = {url for page in site.pages for ref in page.scripts if (url := _same_site(page, ref))}
    elsewhere = sum(
        1 for page in site.pages for ref in set(page.scripts) if _same_site(page, ref) is None
    )
    if elsewhere:
        site.script_gaps.append(
            "Some scripts are loaded from other hosts and were not read, because WAPT stays on your site."
        )
    seen: set[Url] = set()
    if skipped := {url.path for url in declared if client.skips(url)}:
        site.script_gaps.append(not_opened(skipped))
    queue = [(url, True) for url in sorted(declared)]
    while queue:
        url, certain = queue.pop(0)
        if url in seen or client.skips(url):
            continue
        if len(seen) >= MAX_SCRIPTS:
            site.script_problems.append(f"Only the first {MAX_SCRIPTS} scripts were read.")
            break
        seen.add(url)
        on_step(f"Reading {url.path}")
        try:
            response = client.fetch(url)
        except (FetchError, RequestLimitError, ScopeError) as error:
            site.script_problems.append(str(error))
            continue
        if response.status != 200 or response.is_html:
            if certain:
                site.script_problems.append(f"{url.display} is used by a page but could not be read.")
            continue
        if response.cut_short:
            site.script_problems.append(f"{url.display} is very large, so only the first part was read.")
        site.scripts.append(response)
        queue += [(found, False) for found in _mentioned_scripts(site, url, response.text)]
    site.scripts.sort(key=lambda response: response.url)


def _mentioned_scripts(site: SiteContent, script: Url, text: str) -> list[Url]:
    found = set()
    for name in _SCRIPT_NAME.findall(text):
        base = site.base if name.startswith("assets/") else script
        try:
            url = base.join(name)
        except ScopeError:
            continue
        if url.origin == site.base.origin:
            found.add(url)
    return sorted(found)
