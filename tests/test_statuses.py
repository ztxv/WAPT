"""A check may only say "passed" about things it really looked at."""

import json

import pytest
from helpers import FAST, HTML, JS, check, scan, serve, settings_for
from jsonschema import Draft202012Validator

from wapt import storage
from wapt.api.plain import render_plain
from wapt.cli import print_summary
from wapt.engine import FinishedScan, run_scan
from wapt.models import Outcome
from wapt.report import render_report, status_words, verdict
from wapt.source import run_source_scan

SAFE = [
    *HTML,
    ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "no-referrer"),
]


def outcome(looked=(), problems=(), gaps=(), skipped=None):
    result = Outcome(problems=list(problems), gaps=list(gaps), skipped=skipped)
    result.looked(*looked)
    return result


@pytest.mark.parametrize(
    "result, status",
    [
        (outcome(), "nothing_to_check"),
        (outcome(["/"]), "passed"),
        (outcome(["/"], gaps=["x"]), "partly_checked"),
        (outcome(["/"], problems=["x"]), "partly_checked"),
        (outcome(problems=["x"]), "could_not_check"),
        (outcome(gaps=["x"]), "nothing_to_check"),
        (outcome(skipped="x"), "not_applicable"),
    ],
)
def test_passed_has_to_be_earned(result, status):
    assert result.status == status


def tabsplit():
    """Like the app that showed the problem: no cookie until you log in, and no address in its code."""
    return {
        "/": (200, SAFE, '<script src="/app.js"></script>'),
        "/app.js": (200, JS, 'document.title = "TabSplit"'),
    }


def test_no_cookies_and_no_api_addresses_is_not_a_pass(tmp_path):
    with serve(tabsplit()) as site:
        result = scan(tmp_path, site.url)
    assert result["findings"] == []
    for name, words in (("cookies", "No cookies were set"), ("cors", "No API addresses were found")):
        assert check(result, name)["status"] == "nothing_to_check"
        assert words in check(result, name)["notes"][0]
    assert result["summary"]["clear"] is False


def test_a_harmless_cookie_does_not_make_the_cookie_check_complete(tmp_path):
    pages = tabsplit() | {"/": (200, [*SAFE, ("Set-Cookie", "theme=dark; SameSite=Lax; Secure")], "hi")}
    with serve(pages) as site:
        cookies = check(scan(tmp_path, site.url), "cookies")
    assert cookies["status"] == "partly_checked" and cookies["looked_at"] == ["theme"]
    assert any("No login cookie was seen" in gap for gap in cookies["gaps"])


def test_partial_checks_say_so(tmp_path):
    pages = tabsplit() | {"/": (200, SAFE, '<script src="https://cdn.example/x.js"></script>')}
    with serve(pages) as site:
        result = scan(tmp_path, site.url)
    assert check(result, "headers")["status"] == "partly_checked"  # HSTS can't be checked over plain HTTP
    assert "HSTS" in check(result, "headers")["gaps"][0]
    assert check(result, "secrets")["status"] == "partly_checked"  # one script is on another host
    assert "other hosts" in check(result, "secrets")["gaps"][0]


def test_a_page_limit_makes_the_page_checks_partial(tmp_path):
    pages = {"/": (200, SAFE, "".join(f'<a href="/p{n}">x</a>' for n in range(5)))}
    pages |= {f"/p{n}": (200, SAFE, "x") for n in range(5)}
    with serve(pages) as site:
        settings = settings_for(tmp_path, extra="[limits]\nmax_pages = 2\n")
        result = run_scan(site.url, settings, client_options=FAST).result
    for name in ("headers", "secrets"):
        assert check(result, name)["status"] == "partly_checked"
        assert any("first 2 pages" in gap for gap in check(result, name)["gaps"])


def test_only_the_fixed_demo_app_is_clear(demo_results):
    assert demo_results["fixed"]["summary"]["clear"] is True
    assert demo_results["insecure"]["summary"]["clear"] is False


def test_problems_found_can_also_be_partial():
    found = {"status": "findings", "gaps": ["x"], "problems": []}
    assert status_words(found) == "Problems found, partly checked"
    assert status_words(found | {"gaps": []}) == "Problems found"
    assert status_words({"status": "nothing_to_check", "gaps": [], "problems": []}) == "Nothing to check"
    assert status_words({"status": "partly_checked", "gaps": ["x"], "problems": []}) == "Partly checked"


def test_every_place_that_shows_results_uses_the_new_words(tmp_path, capsys):
    with serve(tabsplit()) as site:
        result = scan(tmp_path, site.url)
    html = render_report(result)
    assert "Nothing to check" in html and "Partly checked" in html
    assert "checks saw only part of what they look for, or nothing at all" in verdict(result)
    print_summary(FinishedScan(result, tmp_path))
    printed = capsys.readouterr().out
    assert "Nothing to check" in printed and "Partly checked" in printed and "HSTS" in printed
    row = render_plain([{"scan": result["scan"], "summary": result["summary"]}], "x", False)
    assert "No problems found" not in row and "Partly checked" in row


def source(tmp_path, files):
    for name, text in files.items():
        path = tmp_path / "app" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, "utf-8")
    return run_source_scan(tmp_path / "app", settings_for(tmp_path)).result


def test_source_checks_with_nothing_to_read_do_not_pass(tmp_path):
    result = source(tmp_path, {"src/app.js": "console.log(1)"})
    assert check(result, "source-auth")["status"] == "nothing_to_check"
    assert check(result, "source-input")["status"] == "nothing_to_check"
    assert check(result, "source-database")["status"] == "not_applicable"
    assert check(result, "source-dependencies")["status"] == "nothing_to_check"
    assert result["summary"]["clear"] is False


def test_routes_that_read_no_input_leave_the_input_check_with_nothing(tmp_path):
    result = source(tmp_path, {"server.js": 'app.get("/api/notes", requireUser, (req, res) => res.json(list()));'})
    assert check(result, "source-auth")["status"] == "passed"
    assert check(result, "source-input")["status"] == "nothing_to_check"


def test_packages_that_are_not_on_the_list_are_named(tmp_path):
    packages = {"dependencies": {"next": "99.0.0", "some-tiny-package": "1.0.0"}}
    found = check(source(tmp_path, {"package.json": json.dumps(packages)}), "source-dependencies")
    assert found["status"] == "partly_checked"
    assert "some-tiny-package" in found["gaps"][0] and found["looked_at"] == ["package.json: next"]


def test_supabase_without_tables_is_nothing_to_check(tmp_path):
    result = source(tmp_path, {"supabase/migrations/1.sql": "create extension pgcrypto;"})
    assert check(result, "source-database")["status"] == "nothing_to_check"


def test_the_schema_knows_the_new_statuses(tmp_path):
    from pathlib import Path

    schema = json.loads((Path(__file__).parents[1] / "docs/results.schema.json").read_text("utf-8"))
    with serve(tabsplit()) as site:
        result = scan(tmp_path, site.url)
    Draft202012Validator(schema).validate(result)
    statuses = schema["properties"]["checks"]["items"]["properties"]["status"]["enum"]
    assert {"nothing_to_check", "partly_checked"} <= set(statuses)


def test_scans_saved_by_round_1_are_shown_with_the_honest_words(tmp_path):
    old = {
        "format": "wapt-result",
        "format_version": "1.0",
        "scan": {"id": "20260101-000000-abcdef", "mode": "web", "status": "complete"},
        "summary": {"total": 0, "by_severity": {}, "top_fixes": []},
        "checks": [
            {"id": "cookies", "title": "Cookies", "status": "passed", "problems": [], "notes": ["No cookies were set on the pages WAPT saw."]},
            {"id": "files", "title": "Files", "status": "passed", "problems": [], "notes": []},
        ],
        "findings": [],
    }
    folder = tmp_path / old["scan"]["id"]
    folder.mkdir()
    (folder / "result.json").write_text(json.dumps(old), "utf-8")
    result = storage.load_scan(tmp_path, folder.name)
    assert [c["status"] for c in result["checks"]] == ["nothing_to_check", "passed"]
    assert result["summary"]["clear"] is False
    assert storage.list_scans(tmp_path)[0]["summary"]["clear"] is False
