"""The checks, in the order they run and appear in reports.

A check is a function that takes a `Context` and returns an `Outcome`. It reports problems
by naming a rule and giving evidence; the wording and severity live in the rules files.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from wapt.client import SafeClient
from wapt.hosting import Host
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
    kind: str = "standard"
    host: Host | None = None  # who runs the server, if WAPT could tell
    host_known: bool = False  # False if it couldn't even be looked up


@dataclass(frozen=True)
class Check:
    id: str
    title: str
    run: Callable[[Context], Outcome]
    text: str = ""  # what it looks for, for the Settings page
    opt_in: bool = False  # off until somebody turns it on
    reads_scripts: bool = True  # if no check does, a scan doesn't fetch them


def all_checks() -> tuple[Check, ...]:
    # Imported here because each check module imports Context from this one.
    from wapt.checks import cookies, cors, database, exposed_files, frontend_secrets, headers, https, ports

    return (
        Check("headers", "Security headers", headers.run, "Instructions that tell browsers how to protect your visitors.", reads_scripts=False),
        Check("files", "Exposed files", exposed_files.run, "Settings files, code history and backups that anyone can download."),
        Check("cookies", "Cookies", cookies.run, "Login cookies without their safety settings.", reads_scripts=False),
        Check("https", "HTTP to HTTPS redirect", https.run, "Whether visitors always end up on the secure address.", reads_scripts=False),
        Check("secrets", "Secrets in front-end code", frontend_secrets.run, "Private keys in the code your site sends to browsers."),
        Check("cors", "Access from other websites (CORS)", cors.run, "Whether other websites can read your API's answers."),
        Check(
            "database", "Open database", database.run,
            "Whether strangers can read your Supabase or Firebase tables. WAPT asks the database behind your site for table names and "
            "row counts, never for what's in them.",
            opt_in=True,
        ),
        Check(
            "ports", "Open ports", ports.run,
            "Databases and remote logins that your server leaves open to the internet. A light scan tries 20 ports, standard 100 and deep "
            "1,000. Servers that a company such as Vercel runs for many sites are left alone.",
            opt_in=True, reads_scripts=False,
        ),
    )
