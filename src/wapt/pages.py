"""The lists of past scans that work without JavaScript: scans/index.html, and /plain while WAPT is running."""

from __future__ import annotations

from collections.abc import Callable
from html import escape

from wapt.commands import command
from wapt.report import bar, esc, found, kind_words, level, render_page, site_of, when


def _result(item: dict) -> str:
    scan, summary = item["scan"], item["summary"]
    if scan["status"] == "failed":
        return "<strong>Couldn't be checked</strong>"
    worst = next((name for name, number in summary["by_severity"].items() if number), None)
    if worst:
        some = "<p>Some things couldn't be checked.</p>" if scan["status"] == "incomplete" else ""
        return f"{esc(found(scan['mode'], summary['total']))}, worst is {level(worst)}{some}"
    return "No problems found" if summary["clear"] else "Partly checked, with no problems found in that part"


def _listing(scans: list[dict], link: Callable[[str], str]) -> str:
    """Scans grouped by site, newest first, so it's easy to see a site getting better."""
    groups: dict[str, list[dict]] = {}
    for item in scans:
        groups.setdefault(site_of(item["scan"]), []).append(item)
    if not groups:
        return "<p>Nothing here yet. Your next scan will show up in this list.</p>"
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


def _page(about: str, listing: str, more: str) -> str:
    return render_page("Past scans | WAPT", f'<div class="single"><h1>Past scans</h1>{about}{listing}{more}</div>')


def render_index(scans: list[dict]) -> str:
    """The list in the scans folder, for a double-click with nothing running."""
    return _page(
        '<p class="soft">Pick one to open its report.</p>',
        _listing(scans, lambda scan_id: f"{scan_id}/report.html"),
        f"<h2>New scan</h2><p>Open the dashboard with this command:</p><pre>{escape(command('serve --open'))}</pre>",
    )


def render_plain(scans: list[dict], reports_folder: str, dashboard_missing: bool) -> str:
    if dashboard_missing:
        about = (
            '<p class="notice">The dashboard\'s files are missing, so you were sent here instead. '
            "The README explains how to build them. Everything on this page still works.</p>"
        )
    else:
        about = (
            '<p class="soft">This is the plain view, for when the <a href="/#/">dashboard</a> doesn\'t work. '
            "Pick a scan to open its report.</p>"
        )
    return _page(
        about,
        _listing(scans, lambda scan_id: f"/reports/{scan_id}/report.html"),
        "<h2>New scan</h2><p>This page only shows results. To scan a site from your scope file, run this command:</p>"
        f"<pre>{escape(command('scan http://localhost:3000'))}</pre>"
        "<h2>Saved reports</h2><p>Everything stays on this computer. Double-click index.html in this folder to see every report:</p>"
        f"<pre>{esc(reports_folder)}</pre>",
    )
