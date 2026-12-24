"""CORS settings that let other websites read this site's answers.

The test is an ordinary GET with an Origin header, which is what a browser would send. The
made-up site names end in .example, which is reserved and can never belong to anyone.
"""

from __future__ import annotations

import re

from wapt.checks import Context
from wapt.errors import FetchError, RequestLimitError, ScopeError
from wapt.models import Outcome
from wapt.site import SiteContent, looks_like_action
from wapt.urls import Url

STRANGER = "https://wapt-cors-check.example"
MAX_API_PATHS = 10
_API_PATH = re.compile(r"""["'`](/(?:api|rest|graphql|trpc|v\d)(?:/[\w~.-]{1,80}){0,8})/?["'`]""")


def api_paths(site: SiteContent) -> list[Url]:
    """Find API addresses written in the site's code, leaving out any that sound like actions."""
    texts = [page.response.text for page in site.pages] + [script.text for script in site.scripts]
    paths = {path for text in texts for path in _API_PATH.findall(text) if not looks_like_action(path)}
    return [site.base.with_path(path) for path in sorted(paths)]


def _origins(url: Url) -> tuple[str, ...]:
    # The second one catches servers that only check how the origin starts.
    return (STRANGER, f"{url.scheme}://{url.host}.wapt-cors-check.example", "null")


def _probe(context: Context, url: Url, is_api: bool, outcome: Outcome) -> tuple[str, str] | None:
    """Return (rule id, evidence) for the most serious problem at this address, if there is one."""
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
        if is_api:
            outcome.looked(url.path)
        allowed = (reply.header("Access-Control-Allow-Origin") or "").strip()
        credentials = (reply.header("Access-Control-Allow-Credentials") or "").strip()
        if allowed not in ("*", origin):
            continue
        shown = f"Sent: Origin: {origin}\nGot back: Access-Control-Allow-Origin: {allowed}"
        if credentials:
            shown += f"\nGot back: Access-Control-Allow-Credentials: {credentials}"
        # Browsers refuse to combine * with credentials, so that pairing doesn't expose logins.
        if allowed == origin and credentials == "true":
            return ("CORS-002" if origin == "null" else "CORS-001", shown)
        if is_api and public is None:
            public = ("CORS-003", shown)
        if allowed == "*":
            break  # the answer will be the same for every origin
    return public


def run(context: Context) -> Outcome:
    site = context.site
    outcome = Outcome(problems=list(site.script_problems), gaps=site.page_gaps + site.script_gaps)
    paths = api_paths(site)
    if len(paths) > MAX_API_PATHS:
        outcome.gap(f"{len(paths)} API addresses were found in the code. The first {MAX_API_PATHS} were tested.")
    elif not paths:
        outcome.note("No API addresses were found in the site's code, so only the start page was tested. Your API may still be open to other websites.")

    hits: dict[str, list[tuple[Url, str]]] = {}
    for url, is_api in [(site.start.url, False), *((path, True) for path in paths[:MAX_API_PATHS])]:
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
