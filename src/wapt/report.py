"""Builds the single-file HTML report. It works from a double-click, with nothing running.

The copy in the scans folder links back to the list of past scans. One that was downloaded stands alone.

Everything from a scanned site is untrusted, so every value goes through `esc`. As a second
layer the page's own Content Security Policy blocks all scripts and outside files.
"""

from __future__ import annotations

import base64
import hashlib
import re
import unicodedata
from datetime import UTC, datetime
from functools import cache
from html import escape
from pathlib import Path

from wapt.errors import ScopeError
from wapt.eye import draw_eye
from wapt.kinds import KINDS
from wapt.rulebook import SEVERITIES, load_rules
from wapt.urls import is_local_host, parse_url

_HERE = Path(__file__).parent
_FONT = base64.b64encode((_HERE / "archivo.woff2").read_bytes()).decode()
CSS = "\n".join(
    [
        "/* Archivo, copyright 2020 The Archivo Project Authors, under the SIL Open Font License 1.1 (https://openfontlicense.org) */",
        f'@font-face {{ font-family: Archivo; src: url(data:font/woff2;base64,{_FONT}) format("woff2"); font-weight: 100 900; }}',
        *((_HERE / name).read_text(encoding="utf-8") for name in ("theme.css", "report.css")),
    ]
)
_CSS_HASH = base64.b64encode(hashlib.sha256(CSS.encode()).digest()).decode()
CSP = f"default-src 'none'; style-src 'sha256-{_CSS_HASH}'; font-src data:; base-uri 'none'; form-action 'none'"
# Says which design a saved report has, so older ones can be brought up to date.
REPORT_MARK = '<meta name="wapt-report" content="4">'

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


def turned_off(result: dict) -> str | None:
    """Which checks didn't run because somebody turned them off, so nobody reads their absence as a pass."""
    titles = result["scan"].get("turned_off")
    return f"Turned off in Settings, so not checked: {', '.join(titles)}." if titles else None


def esc(value: object) -> str:
    return escape(str(value), quote=True)


def count(number: int, noun: str) -> str:
    return f"{number} {noun}" if number == 1 else f"{number} {noun}s"


def found(mode: str, number: int) -> str:
    """Source code findings are things to look at, because WAPT can't see how the code is really used."""
    return f"{count(number, 'thing')} to look at" if mode == "source" else count(number, "problem")


def _here(timestamp: str) -> datetime:
    """A saved time, which is in UTC, on this computer's clock."""
    moment = datetime.fromisoformat(timestamp)
    return (moment if moment.tzinfo else moment.replace(tzinfo=UTC)).astimezone()


def when(timestamp: str, zone: bool = False) -> str:
    """This computer's local time, written like the dashboard does. `zone` is for files that may be opened somewhere else."""
    moment = _here(timestamp)
    text = f"{moment:%b} {moment.day}, {moment.year}, {moment.hour % 12 or 12}:{moment:%M %p}"
    if not zone:
        return text
    minutes = int(moment.utcoffset().total_seconds() // 60)
    hours, rest = divmod(abs(minutes), 60)
    offset = f"{'-' if minutes < 0 else '+'}{hours}{f':{rest:02}' if rest else ''}" if minutes else ""
    return f"{text} (UTC{offset})"


def file_name(scan: dict) -> str:
    """What a downloaded report is called. Only letters, digits, spaces, dots, dashes and underscores, for Windows and Mac."""
    site = re.sub(r"[^\w.-]+", " ", unicodedata.normalize("NFC", site_of(scan)))
    return f"WAPT report - {site.strip(' .')[:80].strip(' .') or 'scan'} - {_here(scan['started_at']):%Y-%m-%d}.html"


def site_of(scan: dict) -> str:
    """Which site a scan is about, in the words people know it by. Two scans of one site give the same answer."""
    if scan["mode"] != "web":
        return scan["target"]
    try:
        url = parse_url(scan["target"])
    except ScopeError:  # a result file that somebody edited
        return scan["target"]
    # Moving a site from HTTP to HTTPS keeps it the same site. On your own computer, every port is another app.
    usual = url.port in (80, 443) and not is_local_host(url.host)
    return url.host if usual else f"{url.host}:{url.port}"


def kind_words(scan: dict) -> str:
    return "Source code" if scan["mode"] == "source" else f"{KINDS[scan['kind']].name} scan" if scan["kind"] in KINDS else "Scan"


def render_page(title: str, body: str) -> str:
    """A page without scripts. Reports and lists all have this same header."""
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="{esc(CSP)}">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
{REPORT_MARK}
<title>{esc(title)}</title>
<style>{CSS}</style>
</head>
<body>
<header><b>W.A.P.T</b></header>
<main>{body}</main>
<footer>A clean scan doesn't prove an app is secure.</footer>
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
        return "This site couldn't be checked, so there are no results. This is not a pass."
    if summary["total"] == 0:
        if summary["clear"]:
            if scan.get("turned_off"):
                return f"No problems found by the checks that ran. {count(len(scan['turned_off']), 'check')} turned off in Settings."
            return "No problems found, and every check that applies did its whole job."
        unsure = sum(check["status"] not in ("passed", "not_applicable") for check in result["checks"])
        seen = f"{unsure} of its {len(result['checks'])} checks saw only part of what they look for, or nothing at all."
        return f"No problems found in what WAPT could check, but {seen}"
    counts = [f"{n} {name}" for name in SEVERITIES if (n := summary["by_severity"][name])]
    listed = counts[0] if len(counts) == 1 else f"{', '.join(counts[:-1])} and {counts[-1]}"
    if scan["mode"] == "source":
        return f"WAPT found {count(summary['total'], 'thing')} that need a look: {listed}." if summary["total"] > 1 else f"WAPT found one thing that needs a look: {listed}."
    return f"WAPT found {count(summary['total'], 'problem')}: {listed}."


def level(severity: str) -> str:
    """A severity: always the word, with its color next to it."""
    return f'<span class="level {esc(severity)}"><i></i>{esc(severity.capitalize())}</span>'


def bar(by_severity: dict[str, int], most: int) -> str:
    """How many of each severity, as one line. `most` is the number that fills the whole width."""
    x, parts = 0.0, []
    for name, number in by_severity.items():
        if number:
            width = 100 * number / most
            parts.append(f'<rect class="{esc(name)}" x="{x:.2f}" y="0" width="{max(width - 0.8, 0.5):.2f}" height="6"/>')
            x += width
    return f'<svg class="bar" viewBox="0 0 100 6" preserveAspectRatio="none" aria-hidden="true">{"".join(parts)}</svg>'


def _fix(text: str) -> str:
    """The first line sums it up. Numbered lines become a list, and header lines become code."""
    first, *lines = text.split("\n")
    parts, steps = [f"<p><strong>{esc(first)}</strong></p>"], []
    for line in [*lines, ""]:
        if step := re.match(r"\d+\. (.*)", line):
            steps.append(f"<li>{esc(step[1])}</li>")
            continue
        if steps:
            parts.append(f"<ol>{''.join(steps)}</ol>")
            steps = []
        if line:
            code = re.match(r"[A-Z][\w-]*-[\w-]+: \S", line)
            parts.append(f"<pre>{esc(line)}</pre>" if code else f"<p>{esc(line)}</p>")
    return "".join(parts)


def _place(location: str) -> str:
    return re.sub(r"^https?://[^/]+", "", location) or location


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
    return f"""<details id="{esc(finding["id"])}">
<summary>{level(finding["severity"])}<b>{esc(finding["title"])}{look}</b><code>{esc(_place(finding["location"]))}</code></summary>
<div>
<h4>How to fix it</h4>{_fix(finding["fix"])}
<h4>Evidence</h4><dl><dt>Where</dt><dd><pre>{esc(finding["location"])}</pre></dd>{evidence}</dl>
<h4>Why it matters</h4><p>{esc(finding["what"])}</p><p>{esc(finding["why"])}</p>
<h4>How sure WAPT is</h4><p>{esc(finding["confidence"].capitalize())} confidence. {esc(_guide()[finding["confidence"]])}</p>
<h4>Read more</h4><ul>{references}</ul>
<p class="soft">Rule {esc(finding["rule_id"])}</p>
</div>
</details>"""


@cache
def _guide() -> dict[str, str]:
    return load_rules().confidence_guide


def guess(known: dict) -> str:
    """Something WAPT worked out about the site. It says so if it's only a guess."""
    return known["name"] if known["sure"] else f"Probably {known['name']}"


def site_facts(result: dict) -> list[tuple[str, list[tuple[str, str]]]]:
    """What is known about the site besides its problems, as (title, [(fact, where it comes from)])."""
    info = result.get("site_info")
    if not info:
        return []
    outside = info["outside"] or {"domain": None, "subdomains": [], "seen_ports": [], "notes": []}
    domain = outside["domain"] or {}
    dates = [(f"{word} {domain[key]}", "") for word, key in (("Registered", "registered"), ("Expires", "expires")) if domain.get(key)]
    registrar = [(f"{domain['name']}, at {domain['registrar']}", "According to rdap.org.")] if domain.get("registrar") else []
    facts = [
        ("Hosted by", [(guess(info["hosted_by"]), info["hosted_by"]["why"])] if info["hosted_by"] else []),
        ("Built with", [(guess(tool), tool["why"]) for tool in info["built_with"]]),
        ("Domain", registrar + dates),
        ("Subdomains", [(name, "") for name in outside["subdomains"]]),
        ("Seen by Shodan", [(f"Ports {', '.join(map(str, outside['seen_ports']))}", "Open at some point. WAPT hasn't confirmed this.")] if outside["seen_ports"] else []),
        ("DNS records", [(f"{record['type']} {record['value']}", "") for record in info["dns"]]),
        ("Not looked up", [(note, "") for note in outside["notes"]]),
    ]
    return [(title, rows) for title, rows in facts if rows]


_LONG_LISTS = ("Subdomains", "DNS records")  # closed, so the problems aren't pushed off the page


def _site_info(result: dict) -> str:
    rows, lists = "", ""
    for title, facts in site_facts(result):
        if title in _LONG_LISTS:
            items = "".join(f"<li><code>{esc(fact)}</code></li>" for fact, _ in facts)
            lists += f'<details class="coverage"><summary><b>{esc(title)}: {len(facts)}</b></summary><div><ul>{items}</ul></div></details>'
        else:
            told = "".join(f"<div>{esc(fact)}</div>" + (f"<p>{esc(why)}</p>" if why else "") for fact, why in facts)
            rows += f"<div><dt>{esc(title)}</dt><dd>{told}</dd></div>"
    return f'<h2>About this site</h2><dl class="checks">{rows}</dl>{lists}' if rows or lists else ""


def _checks(result: dict) -> str:
    rows = "".join(
        f"<div><dt>{esc(check['title'])}</dt>"
        f'<dd><strong>{esc(status_words(check))}</strong>'
        + "".join(f"<p>{esc(text)}</p>" for text in explanations(check))
        + "</dd></div>"
        for check in result["checks"]
    )
    return f'<dl class="checks">{rows}</dl>' + (f'<p class="soft">{esc(text)}</p>' if (text := turned_off(result)) else "")


def _top(result: dict) -> str:
    by_id = {finding["id"]: finding for finding in result["findings"]}
    chosen = [by_id[key] for key in result["summary"]["top_fixes"]]
    if not chosen:
        return ""
    items = "".join(
        f'<li>{level(f["severity"])}<div><strong><a href="#{esc(f["id"])}">{esc(f["title"])}</a></strong>'
        f"<p>{esc(f['fix'].split(chr(10))[0])}</p></div></li>"
        for f in chosen
    )
    heading = "Fix this first" if len(chosen) == 1 else f"Fix these {len(chosen)} first"
    return f'<h2>{heading}</h2><ol class="first">{items}</ol>'


def _overview(result: dict) -> str:
    """The left side: the eye, how many of each severity, and where they are."""
    findings, by_severity = result["findings"], result["summary"]["by_severity"]
    total = result["summary"]["total"]
    eye = draw_eye(by_severity, found(result["scan"]["mode"], total))
    key = "".join(f"<li>{level(name)}<b>{number}</b></li>" for name, number in by_severity.items())
    areas = {
        check["id"]: {name: sum(f["check"] == check["id"] and f["severity"] == name for f in findings) for name in by_severity}
        for check in result["checks"]
    }
    most = max([1, *(sum(numbers.values()) for numbers in areas.values())])
    rows = "".join(
        f"<li><span>{esc(check['title'])}</span>"
        + (
            f"{bar(areas[check['id']], most)}<b>{sum(areas[check['id']].values())}</b></li>"
            if any(areas[check["id"]].values())
            else f'<span class="none">{esc(status_words(check))}</span></li>'
        )
        for check in result["checks"]
    )
    return f'<aside><div>{eye}<ul class="key">{key}</ul></div><div class="where"><h2>Where they are</h2><ul class="areas">{rows}</ul></div></aside>'


def _found(result: dict) -> str:
    """Every finding, grouped by severity, all closed."""
    parts = []
    for name in SEVERITIES:
        group = [finding for finding in result["findings"] if finding["severity"] == name]
        if group:
            parts.append(f"<h3>{name.capitalize()}: {len(group)}</h3>" + "".join(map(_finding, group)))
    return "<h2>Everything found, worst first</h2>" + "".join(parts) if parts else ""


def _coverage(result: dict) -> str:
    coverage, source = result["coverage"], result["scan"]["mode"] == "source"
    amount = (
        count(len(coverage["pages"]), "file")
        if source
        else f"{count(len(coverage['pages']), 'page')} and {count(len(coverage['scripts']), 'script')}, "
        f"using {count(coverage['requests_sent'], 'request')}"
    )
    seen = "".join(f"<li><code>{esc(item)}</code></li>" for item in coverage["pages"] + coverage["scripts"])
    notes = "".join(f"<p>{esc(note)}</p>" for note in coverage["notes"])
    return f'<details class="coverage"><summary><b>What WAPT looked at: {amount}</b></summary><div>{notes}<ul>{seen}</ul></div></details>'


# The same arrow as in the dashboard.
_BACK = (
    '<a class="back" href="../index.html"><svg width="16" height="16" viewBox="0 0 18 18" fill="none" stroke="currentColor" '
    'stroke-width="2" aria-hidden="true"><path d="M8 3 2 9l6 6M2 9h14"/></svg>Past scans</a>'
)


def render_report(result: dict, alone: bool = False) -> str:
    """One scan as a page. `alone` leaves out the link to the list, for a copy that is kept somewhere else."""
    scan, tool = result["scan"], result["tool"]
    head = f"<h1>{esc(site_of(scan))}</h1><p class=\"soft\">{esc(kind_words(scan))}, {esc(when(scan['started_at'], zone=True))}</p>"
    body = []
    body.append(f'<p class="verdict">{esc(verdict(result))}</p>')
    if scan["error"]:
        body.append(f'<p class="notice">{esc(scan["error"])}</p>')
    elif scan["status"] == "incomplete":
        body.append(
            '<p class="notice">Some things couldn\'t be checked, and those are not passes. '
            '<a href="#checks">See which ones</a>.</p>'
        )
    body += [_site_info(result), _top(result), _found(result)]
    body.append(f'<h2 id="checks">What was checked</h2>{_checks(result)}{_coverage(result)}')
    body.append(
        f'<p class="soft">Address: <code>{esc(scan["target"])}</code>. '
        f"Scan {esc(scan['id'])}, WAPT {esc(tool['version'])}, rules version {esc(tool['rules_version'])}.</p>"
    )
    side = "" if scan["status"] == "failed" else _overview(result)
    right = f'<div class="right"><div class="head">{"" if alone else _BACK}{head}</div><div class="rest">{"".join(body)}</div></div>'
    return render_page(f"WAPT report: {site_of(scan)}", f'<div class="{"board" if side else "single"}">{side}{right}</div>')
