"""Source code mode: looks through a project folder on this computer.

It only reads files. It never runs the project's code and never uses the network. Rules can't
really understand code, so everything it reports is marked "needs a look".
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

from wapt import __version__, storage
from wapt.engine import FinishedScan, Settings
from wapt.masking import clean
from wapt.models import Outcome, build_result
from wapt.report import render_report
from wapt.rulebook import RuleBook, load_rules
from wapt.source import cors, database, dependencies, logins, route_checks
from wapt.source.project import Project, read_project

log = logging.getLogger("wapt.source")

CHECKS: tuple[tuple[str, str, Callable[[Project, RuleBook], Outcome]], ...] = (
    ("source-auth", "Login checks on API routes", route_checks.check_auth),
    ("source-input", "Input checks on API routes", route_checks.check_input),
    ("source-login-limit", "Limits on login attempts", logins.check_limit),
    ("source-login-cookie", "Login cookie settings", logins.check_cookies),
    ("source-login-timing", "Login timing", logins.check_timing),
    ("source-cors", "CORS settings", cors.check),
    ("source-database", "Row-level security", database.check),
    ("source-dependencies", "Outdated packages", dependencies.check),
)


def run_source_scan(folder: Path, settings: Settings = Settings()) -> FinishedScan:
    started = datetime.now(UTC)
    project = read_project(folder)
    rules = load_rules()
    outcomes = []
    for check_id, title, run in CHECKS:
        try:
            outcome = run(project, rules)
        except Exception:
            log.exception("The %s check stopped unexpectedly", check_id)
            outcome = Outcome(problems=["This check stopped because of a fault in WAPT itself."])
        outcomes.append((check_id, title, outcome))
    incomplete = any(outcome.problems for _, _, outcome in outcomes)
    result = build_result(
        scan={
            "id": storage.new_scan_id(),
            "mode": "source",
            "target": clean(f"{project.name} (source code)"),
            "status": "incomplete" if incomplete else "complete",
            "error": None,
            "started_at": started.isoformat(timespec="seconds"),
            "finished_at": datetime.now(UTC).isoformat(timespec="seconds"),
        },
        outcomes=outcomes,
        rules_version=rules.version,
        tool_version=__version__,
        coverage={
            "pages": sorted(clean(path) for path in project.used),
            "scripts": [],
            "notes": [f"{len(project.files)} source files were read. The ones that mattered are listed here."],
            "requests_sent": 0,
        },
    )
    return FinishedScan(result, storage.save_scan(settings.scans_dir, result, render_report(result)))
