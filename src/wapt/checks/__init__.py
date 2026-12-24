"""The checks, in the order they run and appear in reports.

A check is a function that takes a `Context` and returns an `Outcome`. It reports problems
by naming a rule and giving evidence; the wording and severity live in the rules files.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from wapt.client import SafeClient
from wapt.models import Outcome
from wapt.rulebook import RuleBook
from wapt.site import SiteContent


@dataclass(frozen=True)
class Context:
    client: SafeClient
    site: SiteContent
    rules: RuleBook
    http_port: int | None = None
    more_files: bool = False  # a deep scan tries more file names


@dataclass(frozen=True)
class Check:
    id: str
    title: str
    run: Callable[[Context], Outcome]


def all_checks() -> tuple[Check, ...]:
    # Imported here because each check module imports Context from this one.
    from wapt.checks import cookies, cors, exposed_files, frontend_secrets, headers, https

    return (
        Check("headers", "Security headers", headers.run),
        Check("files", "Exposed files", exposed_files.run),
        Check("cookies", "Cookies", cookies.run),
        Check("https", "HTTP to HTTPS redirect", https.run),
        Check("secrets", "Secrets in front-end code", frontend_secrets.run),
        Check("cors", "Access from other websites (CORS)", cors.run),
    )
