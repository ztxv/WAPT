"""CORS settings that let other websites read this site's answers.

The test is an ordinary GET with an Origin header, which is what a browser would send. The
made-up site names end in .example, which is reserved and can never belong to anyone.
"""

from __future__ import annotations

from wapt.checks import Context
from wapt.checks.api_addresses import find_addresses
from wapt.client import Response
from wapt.errors import FetchError, RequestLimitError, ScopeError
from wapt.models import Outcome
from wapt.skip import not_opened
from wapt.urls import Url

STRANGER = "https://wapt-cors-check.example"
MAX_API_PATHS = 10


def _origins(url: Url) -> tuple[str, ...]:
    # The second one catches servers that only check how the origin starts.
    return (STRANGER, f"{url.scheme}://{url.host}.wapt-cors-check.example", "null")


def _allows_everyone(reply: Response) -> bool:
    return (reply.header("Access-Control-Allow-Origin") or "").strip() == "*"


def _probe(context: Context, url: Url, is_api: bool, outcome: Outcome) -> tuple[str, str] | None:
    """Return (rule id, evidence) for the most serious problem at this address, if there is one.

    Error answers count too: many servers add these headers to a 401 or 404 as well as to the real answer.
    """
    public: tuple[str, str] | None = None
    for origin in _origins(url):
        try:
            reply = context.client.fetch(url, headers={"Origin": origin}, follow=False)
        except (FetchError, RequestLimitError, ScopeError) as error:
            outcome.problem(f"{url.path}: {error}")
            return public
        if reply.status == 429 or reply.status >= 500:
            outcome.problem(f"{url.path}: the site answered with an error (status {reply.status}).")
            return public
        is_page = reply.is_html and reply.status < 400
        if is_api and is_page:
            outcome.gap(f"{url.path} answered with a web page and not with data, so it says little about the API.")
        elif is_api:
            outcome.looked(url.path)
        allowed = (reply.header("Access-Control-Allow-Origin") or "").strip()
        credentials = (reply.header("Access-Control-Allow-Credentials") or "").strip()
        if allowed not in ("*", origin):
            continue
        shown = f"Sent: Origin: {origin}\nGot back: Access-Control-Allow-Origin: {allowed}"
        if reply.status >= 400:
            shown += f"\nThe answer was an error (status {reply.status}), but the same setting usually applies to the real data."
        if credentials:
            shown += f"\nGot back: Access-Control-Allow-Credentials: {credentials}"
        # Browsers refuse to combine * with credentials, so that pairing doesn't expose logins.
        if allowed == origin and credentials == "true":
            return ("CORS-002" if origin == "null" else "CORS-001", shown)
        # Many hosts send * with every page, which is harmless. So a page only counts if it differs from the start page.
        ordinary = is_page or (reply.is_html and _allows_everyone(context.site.start.response))
        if is_api and public is None and not ordinary:
            public = ("CORS-003", shown)
        if allowed == "*":
            break  # the answer will be the same for every origin
    return public


def run(context: Context) -> Outcome:
    site = context.site
    outcome = Outcome(problems=list(site.script_problems), gaps=site.page_gaps + site.script_gaps)
    texts = [page.response.text for page in site.pages] + [script.text for script in site.scripts]
    addresses = find_addresses(texts, site.base.origin)
    paths = list(dict.fromkeys([*addresses.exact, *addresses.prefixes]))
    if skipped := [path for path in paths if context.client.skips(site.base.with_path(path))]:
        outcome.gap(not_opened(skipped))
        paths = [path for path in paths if path not in skipped]
    tested = paths[:MAX_API_PATHS]
    if len(paths) > len(tested):
        outcome.gap(f"{len(paths)} API addresses were found in the code. The first {MAX_API_PATHS} were tested.")
    elif not paths and not skipped:
        outcome.note("No API addresses were found in the site's code, so only the start page was tested. Your API may still be open to other websites.")
    if starts := [p for p in tested if p not in addresses.exact and not any(f"{e}/".startswith(f"{p}/") for e in addresses.exact)]:
        outcome.gap(f"For some addresses only the start was known, so that is what was tested: {', '.join(starts)}.")
    if addresses.avoided:
        outcome.gap(f"Not requested because they sound like actions: {', '.join(addresses.avoided)}.")
    if addresses.elsewhere:
        outcome.note(f"The code also calls {', '.join(addresses.elsewhere)}. If one of those is yours, scan it separately.")

    hits: dict[str, list[tuple[Url, str]]] = {}
    for url, is_api in [(site.start.url, False), *((site.base.with_path(path), True) for path in tested)]:
        found = _probe(context, url, is_api, outcome)
        if found:
            hits.setdefault(found[0], []).append((url, found[1]))
    for rule_id, places in hits.items():
        outcome.add(
            context.rules[rule_id],
            places[0][0].display,
            ("Test", places[0][1]),
            ("Addresses affected", "\n".join(url.display for url, _ in places)),
            places=(url.path for url, _ in places),
        )
    return outcome
