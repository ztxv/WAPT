"""Saves scan results to disk and reads them back.

Each scan gets its own folder:  scans/<scan id>/result.json  and  report.html
"""

from __future__ import annotations

import json
import re
import secrets
from datetime import UTC, datetime
from pathlib import Path

from wapt.errors import WaptError
from wapt.files import write_text_atomic
from wapt.models import FORMAT_NAME, FORMAT_VERSION

DEFAULT_SCANS_DIR = Path("scans")
_SCAN_ID = re.compile(r"\d{8}-\d{6}-[0-9a-f]{6}")


def new_scan_id() -> str:
    return f"{datetime.now(UTC):%Y%m%d-%H%M%S}-{secrets.token_hex(3)}"


def scan_folder(scans_dir: Path, scan_id: str) -> Path:
    """Only well-formed ids become paths, so an id can never point outside the scans folder."""
    if not _SCAN_ID.fullmatch(scan_id):
        raise WaptError("That isn't a valid scan id.")
    return scans_dir / scan_id


def save_scan(scans_dir: Path, result: dict, report_html: str) -> Path:
    folder = scan_folder(scans_dir, result["scan"]["id"])
    write_text_atomic(folder / "report.html", report_html)
    write_text_atomic(folder / "result.json", json.dumps(result, indent=2, ensure_ascii=False) + "\n")
    return folder


def load_scan(scans_dir: Path, scan_id: str) -> dict:
    try:
        result = json.loads((scan_folder(scans_dir, scan_id) / "result.json").read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise WaptError("There is no saved scan with that id.") from None
    except (OSError, ValueError):
        raise WaptError("That scan's result file is damaged and can't be read.") from None
    if not isinstance(result, dict) or result.get("format") != FORMAT_NAME:
        raise WaptError("That scan's result file isn't a WAPT result.")
    major = str(result.get("format_version")).split(".")[0]
    if major == "1":
        return _upgrade(result)
    if major != FORMAT_VERSION.split(".")[0]:
        raise WaptError("That scan was saved by a different version of WAPT that uses another format.")
    return result


# Notes that round 1 of WAPT wrote next to "passed" or "not_applicable", and what they really meant.
_REAL_STATUS = (
    ("No cookies were set", "nothing_to_check"),
    ("No API addresses were found", "nothing_to_check"),
    ("No API routes were found", "nothing_to_check"),
    ("No package list was found", "nothing_to_check"),
    ("The SQL files don't create any tables", "nothing_to_check"),
    ("mentions logins, so it may protect", "partly_checked"),
)


def _upgrade(result: dict) -> dict:
    """Read a result saved in format 1, which said "passed" even when a check saw nothing."""
    for check in result["checks"]:
        check.update(gaps=[], looked_at=[], undecided=[])
        for text, status in _REAL_STATUS:
            if check["status"] != "findings" and any(text in note for note in check["notes"]):
                check["status"] = status
    for finding in result["findings"]:
        finding.update(about=None, places=[])  # round 1 didn't save these, so it can't be compared
    result["summary"]["clear"] = False  # nobody recorded whether every check did its whole job
    return result


def list_scans(scans_dir: Path) -> list[dict]:
    """Return a short summary of every readable scan, newest first."""
    summaries = []
    if scans_dir.is_dir():
        for folder in sorted(scans_dir.iterdir(), key=lambda f: f.name, reverse=True):
            try:
                result = load_scan(scans_dir, folder.name)
                summaries.append({"scan": result["scan"], "summary": result["summary"]})
            except (WaptError, KeyError):
                continue
    return summaries
