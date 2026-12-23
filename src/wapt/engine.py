"""Runs a scan from start to finish. The command line and the API both call `run_scan`."""

from __future__ import annotations

import logging
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from wapt import __version__, ownership, storage
from wapt.checks import Check, Context, all_checks
from wapt.client import SafeClient
from wapt.errors import FetchError, RequestLimitError, ScopeError, WaptError
from wapt.masking import clean
from wapt.models import Outcome, build_result
from wapt.report import render_report
from wapt.rulebook import load_rules
from wapt.scope import DEFAULT_SCOPE_FILE, load_scope
from wapt.site import collect
from wapt.urls import parse_url

log = logging.getLogger("wapt.engine")

Progress = Callable[[int, int, str], None]


@dataclass(frozen=True)
class Settings:
    """Where WAPT keeps its files."""

    scope_file: Path = DEFAULT_SCOPE_FILE
    scans_dir: Path = storage.DEFAULT_SCANS_DIR
    token_file: Path = ownership.DEFAULT_TOKEN_FILE


@dataclass(frozen=True)
class FinishedScan:
    result: dict
    folder: Path

    @property
    def report(self) -> Path:
        return self.folder / "report.html"


def run_scan(
    address: str,
    settings: Settings = Settings(),
    *,
    scan_id: str | None = None,
    http_port: int | None = None,
    local_ca_file: Path | None = None,
    progress: Progress = lambda step, total, text: None,
    client_options: dict | None = None,
) -> FinishedScan:
    """Scan one site and save the result.

    Raises ScopeError or OwnershipError if the target isn't allowed; nothing is saved then.
    A target that is allowed but can't be reached gives a saved result with status "failed".

    http_port: which port should answer plain HTTP, when the HTTPS port isn't 443.
    local_ca_file: an extra certificate to trust, used only for hosts on this computer.
    """
    target = parse_url(address)
    scope = load_scope(settings.scope_file)
    rules = load_rules()
    client = SafeClient(
        scope,
        target,
        token_file=settings.token_file,
        http_port=http_port,
        local_ca_file=local_ca_file,
        **(client_options or {}),
    )
    client.check_allowed(target)

    checks = all_checks()
    total = len(checks) + 2
    started = datetime.now(UTC)
    outcomes: list[tuple[str, str, Outcome]] = []
    coverage: dict = {"pages": [], "scripts": [], "notes": []}
    failure: str | None = None

    progress(0, total, "Making sure this site is yours to scan")
    try:
        client.prove_ownership(target)
        progress(1, total, "Reading the site's pages and scripts")
        site = collect(client, lambda text: progress(1, total, text))
    except (FetchError, RequestLimitError) as error:
        failure = clean(str(error))
    except ScopeError as error:
        if client.requests_sent == 0:
            raise
        # The start page redirected somewhere we may not go.
        failure = clean(f"The start page redirects to an address WAPT may not visit. {error}")

    if failure:
        for check in checks:
            outcomes.append((check.id, check.title, Outcome(problems=[failure])))
    else:
        coverage = {
            "pages": sorted(clean(page.url.display) for page in site.pages),
            "scripts": sorted(clean(script.url.display) for script in site.scripts),
            "notes": site.page_notes + site.script_notes,
        }
        context = Context(client, site, rules, http_port)
        for number, check in enumerate(checks, start=2):
            progress(number, total, f"Checking: {check.title}")
            outcomes.append((check.id, check.title, _run_check(check, context)))

    incomplete = any(outcome.problems for _, _, outcome in outcomes)
    result = build_result(
        scan={
            "id": scan_id or storage.new_scan_id(),
            "mode": "web",
            "target": target.display,
            "status": "failed" if failure else "incomplete" if incomplete else "complete",
            "error": failure,
            "started_at": started.isoformat(timespec="seconds"),
            "finished_at": datetime.now(UTC).isoformat(timespec="seconds"),
        },
        outcomes=outcomes,
        rules_version=rules.version,
        tool_version=__version__,
        coverage={**coverage, "requests_sent": client.requests_sent},
    )
    folder = storage.save_scan(settings.scans_dir, result, render_report(result))
    progress(total, total, "Done")
    return FinishedScan(result, folder)


def _run_check(check: Check, context: Context) -> Outcome:
    """Run one check. If it breaks, say so in the report instead of losing the whole scan."""
    try:
        return check.run(context)
    except WaptError as error:
        return Outcome(problems=[clean(str(error))])
    except Exception:
        log.exception("The %s check stopped unexpectedly", check.id)
        return Outcome(problems=["This check stopped because of a fault in WAPT itself."])


