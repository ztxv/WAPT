"""Saves scan results to disk, reads them back, and deletes them.

Each scan gets its own folder:  scans/<scan id>/result.json  and  report.html
scans/index.html lists the past scans, so their reports can be opened with nothing running.
A deleted scan waits in scans/.deleted for a few seconds, in case the person wants it back.
"""

from __future__ import annotations

import json
import logging
import os
import re
import secrets
from datetime import UTC, datetime
from pathlib import Path

from wapt.errors import WaptError
from wapt.files import write_text_atomic
from wapt.kinds import DEFAULT_KIND
from wapt.models import FORMAT_NAME, FORMAT_VERSION
from wapt.pages import render_index
from wapt.report import REPORT_MARK, render_report

log = logging.getLogger("wapt.storage")

DEFAULT_SCANS_DIR = Path("scans")
RESULT, REPORT, INDEX = "result.json", "report.html", "index.html"
_FILES = (RESULT, REPORT)
_BIN = ".deleted"
_SCAN_ID = re.compile(r"\d{8}-\d{6}-[0-9a-f]{6}")


def new_scan_id() -> str:
    return f"{datetime.now(UTC):%Y%m%d-%H%M%S}-{secrets.token_hex(3)}"


def scan_folder(scans_dir: Path, scan_id: str) -> Path:
    """Only well-formed ids become paths, so an id can never point outside the scans folder."""
    if not _SCAN_ID.fullmatch(scan_id):
        raise WaptError("That isn't a valid scan id.")
    return scans_dir / scan_id


def save_scan(scans_dir: Path, result: dict) -> Path:
    folder = scan_folder(scans_dir, result["scan"]["id"])
    write_text_atomic(folder / REPORT, render_report(result))
    write_text_atomic(folder / RESULT, json.dumps(result, indent=2, ensure_ascii=False) + "\n")
    update_index(scans_dir)
    return folder


def update_index(scans_dir: Path) -> None:
    """Write the list of past scans, and bring reports from older versions up to date so they match it."""
    if not scans_dir.is_dir():
        return
    scans = list_scans(scans_dir)
    for item in scans:
        report = scans_dir / item["scan"]["id"] / REPORT
        try:
            if REPORT_MARK not in report.read_text(encoding="utf-8")[:2000]:
                write_text_atomic(report, render_report(load_scan(scans_dir, item["scan"]["id"])))
        except (OSError, ValueError, KeyError, WaptError) as error:
            log.warning("The report %s could not be updated: %s", report, error)
    try:
        write_text_atomic(scans_dir / INDEX, render_index(scans))
    except OSError as error:  # the scan itself is saved, so this isn't worth stopping for
        log.warning("The list of past scans could not be updated: %s", error)


# -- deleting --------------------------------------------------------------------------------


def _plain_folder(folder: Path, parent: Path) -> bool:
    """True for a real folder directly inside `parent`. A link could lead anywhere, so it doesn't count."""
    return folder.is_dir() and not folder.is_symlink() and folder.resolve().parent == parent.resolve()


def _move(source: Path, target: Path) -> None:
    """Move a scan's own two files, and leave anything else that is in the folder where it is."""
    target.mkdir(parents=True, exist_ok=True)
    for name in _FILES:
        if (source / name).is_file() or (source / name).is_symlink():
            os.replace(source / name, target / name)
    if not any(source.iterdir()):
        source.rmdir()


def delete_scan(scans_dir: Path, scan_id: str) -> None:
    """Take a scan away. `restore_scan` can bring it back until `empty_bin` runs."""
    folder, bin = scan_folder(scans_dir, scan_id), scans_dir / _BIN
    if not _plain_folder(folder, scans_dir) or not (folder / RESULT).is_file() or bin.is_symlink():
        raise WaptError("There is no saved scan with that id.")
    try:
        _move(folder, bin / scan_id)
    except OSError as error:
        raise WaptError(f"That scan couldn't be deleted: {error.strerror or error}. Close the report if it's open.") from None
    update_index(scans_dir)


def restore_scan(scans_dir: Path, scan_id: str) -> None:
    folder, bin = scan_folder(scans_dir, scan_id), scans_dir / _BIN
    if bin.is_symlink() or not _plain_folder(bin / scan_id, bin):
        raise WaptError("That scan is gone for good, so it can't be brought back.")
    try:
        _move(bin / scan_id, folder)
    except OSError as error:
        raise WaptError(f"That scan couldn't be brought back: {error.strerror or error}.") from None
    update_index(scans_dir)


def empty_bin(scans_dir: Path, scan_id: str | None = None) -> None:
    """Remove deleted scans for good: one of them, or all of them. Only touches files WAPT wrote."""
    bin = scans_dir / _BIN
    if not bin.is_dir() or bin.is_symlink():
        return
    for folder in [bin / scan_id] if scan_id else list(bin.iterdir()):
        if not _SCAN_ID.fullmatch(folder.name) or not _plain_folder(folder, bin):
            continue
        try:
            for name in _FILES:
                (folder / name).unlink(missing_ok=True)
            folder.rmdir()
        except OSError as error:
            log.warning("A deleted scan could not be removed: %s", error)
    try:
        bin.rmdir()  # only works when nothing is left in it
    except OSError:
        pass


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
    # Before 2.1 there was only one kind of scan, and it's the one now called standard.
    result["scan"].setdefault("kind", DEFAULT_KIND if result["scan"]["mode"] == "web" else None)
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
    result["scan"].setdefault("kind", DEFAULT_KIND if result["scan"]["mode"] == "web" else None)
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
