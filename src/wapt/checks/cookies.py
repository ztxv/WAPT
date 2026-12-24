"""Cookie flags: Secure, HttpOnly and SameSite."""

from __future__ import annotations

import re
from dataclasses import dataclass

from wapt.checks import Context
from wapt.models import Outcome

_LOGIN_NAME = re.compile(r"(?i)sess|(?:^|[._-])sid$|auth|token|jwt|login|remember|identity|credential")
_ANTI_FORGERY = re.compile(r"(?i)csrf|xsrf")  # scripts are supposed to read these


@dataclass(frozen=True)
class Cookie:
    name: str
    value: str
    flags: tuple[tuple[str, str], ...]

    def flag(self, name: str) -> str | None:
        return next((value for key, value in reversed(self.flags) if key.lower() == name), None)

    @property
    def is_login(self) -> bool:
        return bool(_LOGIN_NAME.search(self.name)) and not _ANTI_FORGERY.search(self.name)

    @property
    def is_deletion(self) -> bool:
        return not self.value or (self.flag("max-age") or "").lstrip("-") == "0" or (self.flag("max-age") or "").startswith("-")

    @property
    def limits_other_sites(self) -> bool:
        return (self.flag("samesite") or "").lower() in ("lax", "strict")

    @property
    def shown(self) -> str:
        """The cookie as it was sent, minus its value and its expiry date (which changes every scan)."""
        flags = "".join(f"; {k}={v}" if v else f"; {k}" for k, v in self.flags if k.lower() != "expires")
        return f"Set-Cookie: {self.name}=****{flags}"


def parse_cookie(header: str) -> Cookie | None:
    first, *rest = header.split(";")
    name, equals, value = first.partition("=")
    if not equals or not name.strip():
        return None
    flags = tuple((k.strip(), v.strip()) for k, _, v in (part.partition("=") for part in rest) if k.strip())
    return Cookie(name.strip(), value.strip().strip('"'), flags)


def run(context: Context) -> Outcome:
    site = context.site
    outcome = Outcome(problems=list(site.page_problems), gaps=list(site.page_gaps))
    local_http = site.start.url.is_local and site.start.url.scheme == "http"
    login_seen = False
    for page in site.pages:
        for response in (*page.response.history, page.response):
            for header in response.get_all("Set-Cookie"):
                cookie = parse_cookie(header)
                if cookie is None or cookie.is_deletion or cookie.name in outcome.looked_at:
                    continue
                outcome.looked(cookie.name)
                login_seen = login_seen or cookie.is_login
                missing = {
                    "COOKIES-001": cookie.flag("secure") is None and not local_http,
                    "COOKIES-002": cookie.flag("httponly") is None,
                    "COOKIES-003": not cookie.limits_other_sites,
                }
                if not cookie.is_login:
                    missing = {"COOKIES-004": missing["COOKIES-001"] or cookie.flag("samesite") is None}
                for rule_id, broken in missing.items():
                    if broken:
                        outcome.add(
                            context.rules[rule_id],
                            response.url.display,
                            ("Cookie", cookie.shown),
                            subject=cookie.name,
                            about=cookie.name,
                            places=[cookie.name],
                        )
    if not outcome.looked_at:
        outcome.note("No cookies were set on the pages WAPT saw. WAPT doesn't log in, so a cookie that is set at login wasn't checked.")
        return outcome
    if not login_seen:
        outcome.gap("No login cookie was seen. WAPT doesn't log in, so a cookie that is set at login wasn't checked.")
    if local_http:
        outcome.gap("The Secure flag wasn't checked, because many apps only turn it on when they run over HTTPS.")
    return outcome
