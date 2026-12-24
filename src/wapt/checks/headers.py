"""Security headers: CSP, HSTS, frame protection, content type options and referrer policy."""

from __future__ import annotations

import re

from wapt.checks import Context
from wapt.models import Outcome
from wapt.site import Page

MIN_HSTS_SECONDS = 180 * 24 * 60 * 60
LOOSE_REFERRER = frozenset({"unsafe-url", "no-referrer-when-downgrade"})
REFERRER_POLICIES = LOOSE_REFERRER | {
    "no-referrer", "origin", "origin-when-cross-origin", "same-origin", "strict-origin", "strict-origin-when-cross-origin",
}  # fmt: skip
ANYWHERE = frozenset({"*", "http:", "https:", "data:", "http://*", "https://*"})

Policy = dict[str, list[str]]
# What a rule reports about one page: (rule id, evidence label, evidence)
Hit = tuple[str, str, str]


def parse_policies(values: list[str]) -> list[Policy]:
    """One header can hold several policies separated by commas. All of them apply at once."""
    policies = []
    for text in ",".join(values).split(","):
        policy: Policy = {}
        for directive in text.split(";"):
            words = directive.split()
            if words:
                policy.setdefault(words[0].lower(), [word.lower() for word in words[1:]])
        if policy:
            policies.append(policy)
    return policies


def script_gaps(policy: Policy) -> list[str]:
    """Say what is loose about a policy's rule for scripts. An empty list means it's fine."""
    sources = policy.get("script-src", policy.get("default-src"))
    if sources is None:
        return ["it has no rule for scripts"]
    gaps = []
    has_nonce_or_hash = any(re.match(r"'(nonce-|sha(256|384|512)-)", source) for source in sources)
    if "'unsafe-inline'" in sources and not has_nonce_or_hash and "'strict-dynamic'" not in sources:
        gaps.append("it allows any inline script ('unsafe-inline')")
    if "'unsafe-eval'" in sources:
        gaps.append("it allows text to be run as code ('unsafe-eval')")
    # With 'strict-dynamic', browsers ignore host and scheme sources, so * there is only a fallback.
    if "'strict-dynamic'" not in sources:
        gaps += [f"it allows scripts from anywhere ({source})" for source in sources if source in ANYWHERE]
    return gaps


def _csp(page: Page) -> list[Hit]:
    header = page.response.get_all("Content-Security-Policy")
    policies = parse_policies([*header, *page.meta_policies])
    if not policies:
        text = "The Content-Security-Policy header was not sent."
        if page.response.header("Content-Security-Policy-Report-Only"):
            text += " A report-only policy was sent, but it doesn't block anything."
        return [("HEADERS-001", "Missing header", text)]
    # A script has to get past every policy, so one strict policy is enough.
    gaps = [script_gaps(policy) for policy in policies]
    if all(gaps):
        shown = ", ".join([*header, *page.meta_policies])
        return [("HEADERS-002", "Policy", f"{shown}\nProblem: {'; '.join(gaps[0])}.")]
    return []


def _hsts(page: Page) -> list[Hit]:
    if page.url.scheme != "https":
        return []
    values = page.response.get_all("Strict-Transport-Security")
    if not values:
        return [("HEADERS-003", "Missing header", "The Strict-Transport-Security header was not sent.")]
    match = re.search(r'(?i)(?:^|;)\s*max-age\s*=\s*"?(\d+)"?\s*(?:;|$)', values[0])
    seconds = int(match.group(1)) if match else 0
    shown = f"Strict-Transport-Security: {values[0]}"
    if seconds == 0:
        return [("HEADERS-003", "Header has no effect", shown)]
    return [("HEADERS-004", "Header", shown)] if seconds < MIN_HSTS_SECONDS else []


def _framing(page: Page) -> list[Hit]:
    # frame-ancestors is ignored in meta tags, so only the header counts here.
    for policy in parse_policies(page.response.get_all("Content-Security-Policy")):
        ancestors = policy.get("frame-ancestors")
        if ancestors is not None and not ANYWHERE & set(ancestors):
            return []
    frame_options = page.response.header("X-Frame-Options")
    if (frame_options or "").strip().lower() in ("deny", "sameorigin"):
        return []
    text = "Neither X-Frame-Options nor a frame-ancestors rule was sent."
    if frame_options:
        text = f"X-Frame-Options: {frame_options}\nBrowsers ignore this value, and no frame-ancestors rule limits framing."
    return [("HEADERS-005", "Missing protection", text)]


def _content_type(page: Page) -> list[Hit]:
    value = page.response.header("X-Content-Type-Options")
    if (value or "").split(",")[0].strip().lower() == "nosniff":
        return []
    text = f"X-Content-Type-Options: {value}" if value else "The X-Content-Type-Options header was not sent."
    return [("HEADERS-006", "Header has no effect" if value else "Missing header", text)]


def _referrer(page: Page) -> list[Hit]:
    words = [w.strip().lower() for w in (page.response.header("Referrer-Policy") or "").split(",")]
    if page.meta_referrer:
        words.append(page.meta_referrer.strip().lower())
    # Browsers use the last value they understand.
    known = [word for word in words if word in REFERRER_POLICIES]
    if not known:
        return [("HEADERS-007", "Missing header", "The Referrer-Policy header was not sent.")]
    return [("HEADERS-008", "Policy in use", known[-1])] if known[-1] in LOOSE_REFERRER else []


def run(context: Context) -> Outcome:
    site = context.site
    outcome = Outcome(problems=list(site.page_problems), gaps=list(site.page_gaps))
    outcome.looked(*(page.url.path for page in site.good_pages))
    # The same header is usually missing on every page. Report that once, listing the pages.
    affected: dict[Hit, list[Page]] = {}
    for page in site.pages:
        for look in (_csp, _hsts, _framing, _content_type, _referrer):
            for hit in look(page):
                affected.setdefault(hit, []).append(page)
    for (rule_id, label, evidence), pages in affected.items():
        paths = ", ".join(sorted(page.url.path for page in pages))
        outcome.add(
            context.rules[rule_id],
            min(pages, key=lambda page: page.url).url.display,
            (label, evidence),
            ("Pages affected", f"{len(pages)} of {len(site.pages)}: {paths}"),
            places=(page.url.path for page in pages),
        )
    if site.start.url.scheme == "http":
        outcome.gap("The always-use-HTTPS header (HSTS) wasn't checked, because it only works over HTTPS.")
    return outcome
