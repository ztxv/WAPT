"""The lists of past scans that work without JavaScript: scans/index.html and the dashboard's /plain page."""

from __future__ import annotations

from collections.abc import Callable
from html import escape

from wapt.commands import command
from wapt.report import bar, count, esc, kind_words, level, render_page, site_of, when

DASHBOARD_LINKS = [("New scan", "/#/"), ("Past scans", "/#/past"), ("Settings", "/#/settings")]


def _result(item: dict) -> str:
    scan, summary = item["scan"], item["summary"]
    if scan["status"] == "failed":
        return "<strong>Couldn't check</strong>"
    worst = next((name for name, number in summary["by_severity"].items() if number), None)
    if worst:
        words = f"{esc(count(summary['total'], 'problem' if scan['mode'] == 'web' else 'thing'))}, worst is {level(worst)}"
    elif summary["clear"]:
        words = "No problems found"
    else:
        words = "<strong>Partly checked</strong>, with no problems found in that part"
    return words + ("<p>Some things couldn't be checked.</p>" if scan["status"] == "incomplete" else "")


def _listing(scans: list[dict], link: Callable[[str], str]) -> str:
    """Scans grouped by site, newest first, so it's easy to see a site getting better."""
    groups: dict[str, list[dict]] = {}
    for item in scans:
        groups.setdefault(site_of(item["scan"]), []).append(item)
    if not groups:
        return "<p>No scans yet.</p>"
    parts = []
    for site, items in groups.items():
        most = max([1, *(item["summary"]["total"] for item in items)])
        rows = "".join(
            f'<li><a href="{esc(link(item["scan"]["id"]))}">{esc(when(item["scan"]["started_at"]))}</a>'
            f"<span>{esc(kind_words(item['scan']))}</span><div>{_result(item)}</div>{bar(item['summary']['by_severity'], most)}</li>"
            for item in items
        )
        parts.append(f'<h2>{esc(site)}</h2><ul class="scans">{rows}</ul>')
    return "".join(parts)


def render_index(scans: list[dict], *, served: bool = False) -> str:
    """The list of every report. `served` is for when the dashboard shows it, which can link to the rest."""
    body = f"<h1>All reports</h1>{_listing(scans, lambda scan_id: f'{scan_id}/report.html')}"
    if not served:
        body += f"<h2>Start a new scan</h2><p>Open the dashboard with this command:</p><pre>{escape(command('serve --open'))}</pre>"
    links = [*(DASHBOARD_LINKS if served else []), ("All reports", None)]
    return render_page("WAPT: all reports", links, f'<div class="single">{body}</div>')


def render_plain(scans: list[dict], reports_folder: str, dashboard_missing: bool) -> str:
    body = "<h1>Past scans</h1>"
    if dashboard_missing:
        body += (
            '<p class="notice">The dashboard\'s files are missing, so you were sent here instead. '
            "The README explains how to build them. Everything on this page still works.</p>"
        )
    body += _listing(scans, lambda scan_id: f"/reports/{scan_id}/report.html")
    dashboard = "" if dashboard_missing else 'use the <a href="/#/">dashboard</a> or '
    body += (
        f"<h2>Start a scan</h2><p>This page only shows results. To scan a site from your scope file, {dashboard}"
        f"run this command:</p><pre>{escape(command('scan http://localhost:3000'))}</pre>"
        f"<h2>Where the reports are</h2><p>Open index.html in this folder with a double-click:</p><pre>{esc(reports_folder)}</pre>"
    )
    links = [*([] if dashboard_missing else DASHBOARD_LINKS), ("Plain view", None)]
    return render_page("WAPT: past scans", links, f'<div class="single">{body}</div>')
