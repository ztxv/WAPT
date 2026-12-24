"""Compares two scans of the same site: what was fixed, what is still there, what is new, and what wasn't checked.

The careful part is "fixed". A problem that is missing from the newer scan only counts as fixed if that scan
looked at the same place again. Otherwise it goes under "not checked this time", with the reason.
"""

from __future__ import annotations

import re
from pathlib import Path

from wapt import storage
from wapt.errors import WaptError
from wapt.models import COULD_NOT_CHECK, FOUND, NOT_APPLICABLE, NOTHING_TO_CHECK, PARTLY_CHECKED, PASSED
from wapt.urls import is_local_host, parse_url

FORMAT_NAME, FORMAT_VERSION = "wapt-comparison", "1.0"
GROUPS = ("fixed", "still_there", "new", "not_checked")

# These checks read everything there is, so if one did its whole job, a key or route that is gone is really gone.
# Cookies, pages and API addresses are different: one that didn't show up this time may simply not have been sent.
_READS_EVERYTHING = re.compile(r"secrets|files|https|source-.+")
# Build tools put a code in file names that changes with every build: index-Ab12Cd34.js
_BUILD_CODE = re.compile(r"[-.](?=[\w-]*[A-Z0-9])[\w-]{8,}(?=\.(?:m?js|css)\b)")


def _site(scan: dict) -> tuple[str, ...]:
    if scan["mode"] != "web":
        return scan["mode"], scan["target"]
    url = parse_url(scan["target"])
    # Moving a site from HTTP to HTTPS keeps it the same site. On your own computer, every port is another app.
    usual = url.port in (80, 443) and not is_local_host(url.host)
    return "web", url.host if usual else f"{url.host}:{url.port}"


def _key(finding: dict) -> tuple[str, str]:
    return finding["rule_id"], _BUILD_CODE.sub("", finding["about"])


def _pair(older: list[dict], newer: list[dict]) -> tuple[list[tuple[dict, dict]], list[dict], list[dict]]:
    """Match up the findings that are about the same thing: exact matches first, then ones that only moved."""
    pairs: list[tuple[dict, dict]] = []
    for key in (lambda f: f["id"], _key):
        waiting: dict[object, list[dict]] = {}
        for finding in older:
            waiting.setdefault(key(finding), []).append(finding)
        left = []
        for finding in newer:
            if matches := waiting.get(key(finding)):
                pairs.append((matches.pop(0), finding))
            else:
                left.append(finding)
        older, newer = [finding for matches in waiting.values() for finding in matches], left
    return pairs, older, newer


def _why_not_checked(finding: dict, checks: dict[str, dict]) -> str | None:
    """Why the newer scan can't say that this problem is gone. None if it can."""
    check = checks.get(finding["check"])
    if check is None:
        return "This check wasn't part of the newer scan."
    said = " ".join(check["problems"] + check["gaps"])
    if check["status"] == COULD_NOT_CHECK:
        return f"The newer scan couldn't do this check. {said}".strip()
    if check["status"] == NOTHING_TO_CHECK:
        return "This check had nothing to look at in the newer scan."
    if check["status"] == NOT_APPLICABLE:
        return "This check doesn't apply to the newer scan."
    undecided = sorted(set(finding["places"]) & set(check["undecided"]))
    if undecided:
        return f"The newer scan looked at {', '.join(undecided[:3])} but couldn't decide. {said}".strip()
    if _READS_EVERYTHING.fullmatch(finding["check"]) and not said and check["status"] in (PASSED, FOUND, PARTLY_CHECKED):
        return None
    missed = sorted(set(finding["places"]) - set(check["looked_at"]))
    if missed or not finding["places"]:
        more = f" and {len(missed) - 3} more" if len(missed) > 3 else ""
        return f"The newer scan didn't look at {', '.join(missed[:3]) or 'the same place'}{more} again."
    return None


def compare(older: dict, newer: dict) -> dict:
    """Compare two results. Give them in either order: the start times decide which is older."""
    older, newer = sorted((older, newer), key=lambda result: result["scan"]["started_at"])
    if older["scan"]["id"] == newer["scan"]["id"]:
        raise WaptError("That is the same scan twice. Pick two different scans.")
    if _site(older["scan"]) != _site(newer["scan"]):
        raise WaptError(
            f"Only two scans of the same site can be compared. These are {older['scan']['target']} and {newer['scan']['target']}."
        )
    if older["scan"]["status"] == "failed":
        raise WaptError("The older scan couldn't read the site, so there is nothing to compare with.")
    if any(finding["about"] is None for finding in older["findings"] + newer["findings"]):
        raise WaptError(
            "One of these scans was saved by an older version of WAPT, which didn't record enough to compare. Scan again to get a new starting point."
        )

    pairs, gone, added = _pair(older["findings"], newer["findings"])
    then = {check["id"]: check for check in older["checks"]}
    now = {check["id"]: check for check in newer["checks"]}
    groups: dict[str, list[dict]] = {name: [] for name in GROUPS}
    groups["still_there"] = [{**finding, "reason": None} for _, finding in pairs]
    for finding in gone:
        reason = _why_not_checked(finding, now)
        groups["not_checked" if reason else "fixed"].append({**finding, "reason": reason})
    for finding in added:
        unseen = _why_not_checked(finding, then)
        reason = "The older scan didn't look at this, so it may not be new." if unseen else None
        groups["new"].append({**finding, "reason": reason})

    # Keep the order each scan already has, which puts the most serious first.
    order = {id: index for index, id in enumerate(f["id"] for f in newer["findings"] + older["findings"])}
    for findings in groups.values():
        findings.sort(key=lambda finding: order[finding["id"]])
    notes = []
    if older["tool"]["rules_version"] != newer["tool"]["rules_version"]:
        notes.append("WAPT's rules changed between these scans, so some differences may come from the rules and not from your app.")
    return {
        "format": FORMAT_NAME,
        "format_version": FORMAT_VERSION,
        "older": older["scan"],
        "newer": newer["scan"],
        "summary": {name: len(groups[name]) for name in GROUPS},
        "notes": notes,
        **groups,
    }


def _before(scans: list[dict], newer: dict) -> dict | None:
    """The scan of the same site that came before this one, leaving out scans that failed."""
    for item in scans:
        scan = item["scan"]
        earlier = (scan["started_at"], scan["id"]) < (newer["started_at"], newer["id"])
        if earlier and scan["status"] != "failed" and _site(scan) == _site(newer):
            return scan
    return None


def compare_saved(scans_dir: Path, older_id: str | None = None, newer_id: str | None = None) -> dict:
    """Compare two saved scans. Without ids, it's the latest scan with the one before it of the same site."""
    if older_id and newer_id:
        return compare(storage.load_scan(scans_dir, older_id), storage.load_scan(scans_dir, newer_id))
    # An id holds the time a scan ended, so sort by when each one started, like compare() does.
    scans = sorted(storage.list_scans(scans_dir), key=lambda item: (item["scan"]["started_at"], item["scan"]["id"]), reverse=True)
    if newer_id or older_id:
        newer = storage.load_scan(scans_dir, newer_id or older_id)
    elif len(scans) < 2:
        raise WaptError("You need at least two saved scans of the same site. Scan it again after you change something.")
    else:
        newer = storage.load_scan(scans_dir, scans[0]["scan"]["id"])
    older = _before(scans, newer["scan"])
    if older is None:
        raise WaptError(f"There is no earlier scan of {newer['scan']['target']} to compare with.")
    return compare(storage.load_scan(scans_dir, older["id"]), newer)
