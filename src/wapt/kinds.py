"""The three kinds of scan. They differ in how much they look at. None of them attacks anything.

The limits here are ceilings. The scope file can lower them, and the fixed maximums in scope.py still apply.
"""

from __future__ import annotations

from dataclasses import dataclass

from wapt.errors import WaptError
from wapt.scope import DEFAULT_SPEED, LIMITS, Limits, Scope


@dataclass(frozen=True)
class Kind:
    id: str
    name: str
    headline: str
    text: str
    max_pages: int
    max_requests: int
    checks: tuple[str, ...] | None = None  # None means every check
    more_files: bool = False  # try the longer list of files that shouldn't be public

    @property
    def reads_scripts(self) -> bool:
        return self.checks is None


KINDS = {
    kind.id: kind
    for kind in (
        Kind(
            "light",
            "Light",
            "A quick look at the front door.",
            "Checks the first page for security headers, cookies, and HTTPS.",
            max_pages=1,
            max_requests=20,
            checks=("headers", "cookies", "https"),
        ),
        Kind("standard", "Standard", "The everyday scan.", "Every check that's on in Settings.", max_pages=10, max_requests=200),
        Kind(
            "deep",
            "Deep",
            "Everything WAPT can see.",
            "Every check that's on in Settings, with a longer list of files that shouldn't be public.",
            max_pages=25,
            max_requests=500,
            more_files=True,
        ),
    )
}
DEFAULT_KIND = "standard"


def get_kind(name: str) -> Kind:
    try:
        return KINDS[name]
    except KeyError:
        raise WaptError(f"There is no kind of scan called {name!r}. Pick one of: {', '.join(KINDS)}.") from None


def limits_for(kind: Kind, scope: Scope, speed: float | None = None) -> Limits:
    """The limits one scan runs with. Whatever is lowest wins: the kind, the chosen speed or the scope file."""

    def lowest(name: str, wanted: float) -> float:
        return min(wanted, scope.own_limits.get(name, wanted), LIMITS[name][1])

    own_speed = scope.own_limits.get("requests_per_second")
    return Limits(
        requests_per_second=lowest("requests_per_second", speed or own_speed or DEFAULT_SPEED),
        timeout_seconds=scope.limits.timeout_seconds,
        max_requests=lowest("max_requests", kind.max_requests),
        max_pages=lowest("max_pages", kind.max_pages),
    )


def describe(kind: Kind, scope: Scope) -> dict:
    """What the dashboard shows about a kind, with the limits it would really have."""
    limits = limits_for(kind, scope)
    return {
        "id": kind.id,
        "name": kind.name,
        "headline": kind.headline,
        "text": kind.text,
        "checks": list(kind.checks) if kind.checks else None,
        "max_pages": limits.max_pages,
        "max_requests": limits.max_requests,
        "lowered": limits.max_pages < kind.max_pages or limits.max_requests < kind.max_requests,
    }
