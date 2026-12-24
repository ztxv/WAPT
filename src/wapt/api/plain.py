"""The /plain page: past scans without any JavaScript, for when the dashboard isn't working."""

from __future__ import annotations

from wapt.report import count, esc, render_page, when

_STATUS = {"complete": "", "incomplete": "Some things couldn't be checked", "failed": "The site couldn't be checked"}


def _row(item: dict) -> str:
    scan, summary = item["scan"], item["summary"]
    worst = next((name for name, number in summary["by_severity"].items() if number), None)
    if scan["status"] == "failed":
        found = '<span class="could_not_check">Couldn\'t check</span>'
    elif worst:
        found = f'{esc(count(summary["total"], "problem"))}, worst is <span class="sign {esc(worst)}">{esc(worst.capitalize())}</span>'
    elif summary["clear"]:
        found = '<span class="passed">No problems found</span>'
    else:
        found = '<span class="partly_checked">Partly checked</span><p>No problems in what WAPT could check.</p>'
    status = _STATUS[scan["status"]]
    note = f"<p>{esc(status)}</p>" if status and scan["status"] != "failed" else ""
    return (
        f'<tr><th scope="row"><a href="/reports/{esc(scan["id"])}">{esc(scan["target"])}</a></th>'
        f"<td>{esc(when(scan['started_at']))}</td><td>{found}{note}</td></tr>"
    )


def render_plain(scans: list[dict], reports_folder: str, dashboard_missing: bool) -> str:
    body = ""
    if dashboard_missing:
        body += (
            '<p class="notice">The dashboard\'s files are missing, so you were sent here instead. '
            "The README explains how to build them. Everything on this page still works.</p>"
        )
    body += "<h2>Past scans</h2>"
    if scans:
        body += (
            '<table class="stack"><thead><tr><th scope="col">Site</th><th scope="col">Scanned</th>'
            f'<th scope="col">Result</th></tr></thead><tbody>{"".join(map(_row, scans))}</tbody></table>'
        )
    else:
        body += "<p>No scans yet.</p>"
    dashboard = "" if dashboard_missing else 'use the <a href="/">dashboard</a> or '
    body += (
        f"<h2>Start a scan</h2><p>This page only shows results. To scan a site from your scope file, {dashboard}"
        "run this command:</p><pre>python -m wapt scan http://localhost:3000</pre>"
        f"<h2>Where the reports are</h2><p>Each report is a file you can open with a double-click:</p><pre>{esc(reports_folder)}</pre>"
    )
    return render_page("WAPT: past scans", "<p>WAPT plain view</p><h1>Past scans and reports</h1>", body)
