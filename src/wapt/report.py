"""Builds the single-file HTML report. It works from a double-click, with nothing running.

Everything from a scanned site is untrusted, so every value goes through `esc`. As a second
layer the page's own Content Security Policy blocks all scripts and outside files.
"""

from __future__ import annotations

import base64
import hashlib
from datetime import datetime
from functools import cache
from html import escape
from pathlib import Path

from wapt.rulebook import SEVERITIES, load_rules

CSS = (Path(__file__).parent / "report.css").read_text(encoding="utf-8")
_CSS_HASH = base64.b64encode(hashlib.sha256(CSS.encode()).digest()).decode()
CSP = f"default-src 'none'; style-src 'sha256-{_CSS_HASH}'; base-uri 'none'; form-action 'none'"

STATUS_WORDS = {
    "passed": "Passed",
    "findings": "Problems found",
    "partly_checked": "Partly checked",
    "nothing_to_check": "Nothing to check",
    "could_not_check": "Couldn't check",
    "not_applicable": "Doesn't apply",
}


def status_words(check: dict) -> str:
    """The status as people see it. It says so if a check that found problems also missed something."""
    words = STATUS_WORDS[check["status"]]
    if check["status"] == "findings" and (check["gaps"] or check["problems"]):
        return f"{words}, partly checked"
    return words


def explanations(check: dict) -> list[str]:
    """Everything a check has to say about itself, most important first."""
    problems = check["problems"]
    if check["status"] != "could_not_check":
        problems = [f"Couldn't check: {text}" for text in problems]
    return [*problems, *(f"Not covered: {text}" for text in check["gaps"]), *check["notes"]]


def esc(value: object) -> str:
    return escape(str(value), quote=True)


def count(number: int, noun: str) -> str:
    return f"{number} {noun}" if number == 1 else f"{number} {noun}s"


def when(timestamp: str) -> str:
    moment = datetime.fromisoformat(timestamp)
    return f"{moment.day} {moment:%B %Y, %H:%M} UTC"


def render_page(title: str, header: str, body: str) -> str:
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="{esc(CSP)}">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>{esc(title)}</title>
<style>{CSS}</style>
</head>
<body>
<header><div>{header}</div></header>
<main>{body}</main>
<footer>WAPT looks for common mistakes. A clean report doesn't prove that an app is secure.</footer>
</body>
</html>
"""


def needs_a_look(finding: dict) -> bool:
    """Low confidence means a person has to decide whether it's really a problem."""
    return finding["confidence"] == "low"


def verdict(result: dict) -> str:
    """One plain sentence that sums up the scan."""
    scan, summary = result["scan"], result["summary"]
    if scan["status"] == "failed":
        return "WAPT couldn't check this site, so there are no results. This is not a pass."
    if summary["total"] == 0:
        if summary["clear"]:
            return "WAPT found no problems, and every check that applies did its whole job."
        unsure = sum(check["status"] not in ("passed", "not_applicable") for check in result["checks"])
        seen = f"{unsure} of its {len(result['checks'])} checks saw only part of what they look for, or nothing at all."
        return f"WAPT found no problems in what it could check, but {seen}"
    counts = [f"{n} {name}" for name in SEVERITIES if (n := summary["by_severity"][name])]
    listed = counts[0] if len(counts) == 1 else f"{', '.join(counts[:-1])} and {counts[-1]}"
    if scan["mode"] == "source":
        return f"WAPT found {count(summary['total'], 'thing')} that need a look: {listed}." if summary["total"] > 1 else f"WAPT found one thing that needs a look: {listed}."
    return f"WAPT found {count(summary['total'], 'problem')}: {listed}."


def _sign(severity: str) -> str:
    return f'<span class="sign {esc(severity)}">{esc(severity.capitalize())}</span>'


def _finding(finding: dict) -> str:
    evidence = "".join(
        f"<dt>{esc(item['label'])}</dt><dd><pre>{esc(item['value'])}</pre></dd>"
        for item in finding["evidence"]
    )
    references = "".join(
        f'<li><a href="{esc(r["url"])}" rel="noreferrer">{esc(r["id"])}: {esc(r["title"])}</a></li>'
        for r in finding["references"]
    )
    look = ' <i class="look">Needs a look</i>' if needs_a_look(finding) else ""
    is_open = " open" if finding["severity"] in ("critical", "high") else ""
    return f"""<details id="{esc(finding["id"])}"{is_open}>
<summary>{_sign(finding["severity"])}<b>{esc(finding["title"])}{look}</b><span>{esc(finding["rule_id"])}</span></summary>
<div>
<h3>What is wrong</h3><p class="text">{esc(finding["what"])}</p>
<h3>Where</h3><p><code>{esc(finding["location"])}</code></p>
<h3>Evidence</h3><dl>{evidence}</dl>
<h3>Why it matters</h3><p class="text">{esc(finding["why"])}</p>
<h3>How to fix it</h3><p class="text">{esc(finding["fix"])}</p>
<h3>How sure WAPT is</h3><p>{esc(finding["confidence"].capitalize())} confidence. {esc(_guide()[finding["confidence"]])}</p>
<h3>Read more</h3><ul>{references}</ul>
</div>
</details>"""


@cache
def _guide() -> dict[str, str]:
    return load_rules().confidence_guide


def _checks(result: dict) -> str:
    rows = "".join(
        f'<tr><th scope="row">{esc(check["title"])}</th>'
        f'<td><span class="{esc(check["status"])}">{esc(status_words(check))}</span>'
        + "".join(f"<p>{esc(text)}</p>" for text in explanations(check))
        + "</td></tr>"
        for check in result["checks"]
    )
    return (
        '<table class="stack"><thead><tr><th scope="col">Check</th><th scope="col">Result</th></tr></thead>'
        f"<tbody>{rows}</tbody></table>"
    )


def _top(result: dict) -> str:
    by_id = {finding["id"]: finding for finding in result["findings"]}
    chosen = [by_id[key] for key in result["summary"]["top_fixes"]]
    if not chosen:
        return ""
    items = "".join(
        f'<li>{_sign(f["severity"])}<div><strong><a href="#{esc(f["id"])}">{esc(f["title"])}</a></strong>'
        f"<p>{esc(f['fix'].split(chr(10))[0])}</p></div></li>"
        for f in chosen
    )
    heading = "Fix this first" if len(chosen) == 1 else f"Fix these {len(chosen)} first"
    return f'<h2>{heading}</h2><ol class="first">{items}</ol>'


def render_report(result: dict) -> str:
    scan, coverage = result["scan"], result["coverage"]
    header = (
        f"<p>WAPT scan report</p><h1>{esc(scan['target'])}</h1><p>Scanned {esc(when(scan['started_at']))}</p>"
    )
    body = [f'<p class="verdict">{esc(verdict(result))}</p>']
    if scan["error"]:
        body.append(f'<p class="notice">{esc(scan["error"])}</p>')
    elif scan["status"] == "incomplete":
        body.append(
            '<p class="notice">Some things couldn\'t be checked, and those are not passes. '
            '<a href="#checks">See which ones</a>.</p>'
        )
    body.append(_top(result))
    if result["findings"]:
        body.append("<h2>Everything WAPT found</h2>" + "".join(map(_finding, result["findings"])))
    body.append(f'<h2 id="checks">What was checked</h2>{_checks(result)}')

    seen = "".join(f"<li><code>{esc(item)}</code></li>" for item in coverage["pages"] + coverage["scripts"])
    notes = "".join(f"<p>{esc(note)}</p>" for note in coverage["notes"])
    amount = (
        count(len(coverage["pages"]), "file")
        if scan["mode"] == "source"
        else f"{count(len(coverage['pages']), 'page')} and {count(len(coverage['scripts']), 'script')}, "
        f"using {count(coverage['requests_sent'], 'request')}"
    )
    body.append(f"<h2>What WAPT looked at</h2><p>{amount}.</p>{notes}<ul>{seen}</ul>")
    tool = result["tool"]
    body.append(
        f"<p>Scan {esc(scan['id'])}, WAPT {esc(tool['version'])}, rules version {esc(tool['rules_version'])}.</p>"
    )
    return render_page(f"WAPT report: {scan['target']}", header, "".join(body))
