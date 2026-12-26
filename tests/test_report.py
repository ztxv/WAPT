import json
from pathlib import Path

import jsonschema
from helpers import HTML, serve

from wapt.models import Outcome, build_result
from wapt.report import render_report, verdict
from wapt.rulebook import Reference, Rule

SCHEMA = json.loads((Path(__file__).parent.parent / "docs" / "results.schema.json").read_text("utf-8"))
ATTACK = "<script>alert(1)</script>\"' onload=x <img src=x onerror=alert(1)>"


def rule(number=1, severity="high", confidence="high"):
    return Rule(
        f"TEST-{number:03}", f"Title {number}", "test", severity, confidence, "t", "what", "why", "fix",
        (Reference("CWE-79", "XSS", "https://cwe.mitre.org/"),),
    )  # fmt: skip


def result_with(outcome, status="complete", error=None, target="http://localhost/"):
    return build_result(
        scan={
            "id": "20260101-000000-abcdef", "mode": "web", "kind": "standard", "target": target, "status": status, "error": error,
            "started_at": "2026-01-01T00:00:00+00:00", "finished_at": "2026-01-01T00:00:05+00:00",
        },
        outcomes=[("test", "Test check", outcome)],
        rules_version="1",
        tool_version="0",
        coverage={"pages": [], "scripts": [], "notes": [], "requests_sent": 1},
    )  # fmt: skip


def test_text_from_a_scanned_site_cannot_become_html():
    outcome = Outcome()
    outcome.add(rule(), "http://localhost/" + ATTACK, ("Header " + ATTACK, ATTACK))
    outcome.note(ATTACK)
    outcome.problem(ATTACK)
    html = render_report(result_with(outcome, "incomplete", ATTACK, "http://localhost/" + ATTACK))
    assert "<script" not in html and "<img" not in html
    assert html.count("&lt;script&gt;alert(1)&lt;/script&gt;") >= 6
    assert "default-src &#x27;none&#x27;" in html


def test_the_report_needs_no_other_files():
    html = render_report(result_with(Outcome())).replace("url(data:font/woff2;base64,", "", 1)  # inside the file already
    for word in ("<link", "<script", "@import", "url(", " src="):
        assert word not in html


def test_findings_are_in_a_fixed_order_and_top_fixes_are_different_rules():
    one, two = Outcome(), Outcome()
    entries = [
        (rule(3, "low"), "a"), (rule(1, "critical", "low"), "b"), (rule(2, "critical"), "z"), (rule(2, "critical"), "a"),
        (rule(5, "info"), "a"), (rule(4, "medium"), "a"),
    ]  # fmt: skip
    for entry in entries:
        one.add(*entry, ("e", "v"))
    for entry in reversed(entries):
        two.add(*entry, ("e", "v"))
    result = result_with(one)
    assert result == result_with(two)
    assert [(f["rule_id"], f["location"]) for f in result["findings"]] == [
        ("TEST-002", "a"), ("TEST-002", "z"), ("TEST-001", "b"), ("TEST-004", "a"), ("TEST-003", "a"), ("TEST-005", "a"),
    ]  # fmt: skip
    assert [key[:8] for key in result["summary"]["top_fixes"]] == ["TEST-002", "TEST-001", "TEST-004"]
    jsonschema.validate(result, SCHEMA)


def test_a_failed_scan_never_reads_like_a_pass():
    result = result_with(Outcome(problems=["offline"]), "failed", "Nothing is answering")
    assert "This is not a pass" in verdict(result)
    html = render_report(result)
    assert "Couldn&#x27;t check" in html and "Nothing is answering" in html and ">Passed<" not in html


def test_a_real_scan_matches_the_written_format(tmp_path):
    from helpers import scan

    with serve({"/": (200, HTML, "<html>")}) as site:
        jsonschema.validate(scan(tmp_path, site.url), SCHEMA)
