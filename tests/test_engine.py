import json

import pytest
from helpers import FAST, HTML, JS, scan, serve, settings_for

from wapt import checks, storage
from wapt.checks import Check
from wapt.cli import main
from wapt.engine import run_scan
from wapt.errors import FetchError, ScopeError, WaptError
from wapt.models import Outcome
from wapt.site import looks_like_action

PAGE = """<html><body><a href="/about">a</a><a href="/logout">b</a><a href="/items?delete=1">c</a>
<a href="http://evil.test/">d</a><a href="/api/users/deleteAll">e</a><script src="/app.js"></script>
<script src="https://cdn.test/x.js"></script></body></html>"""


def use_checks(monkeypatch, *runs):
    fake = tuple(Check(f"check{n}", f"Check {n}", run) for n, run in enumerate(runs))
    monkeypatch.setattr("wapt.engine.all_checks", lambda: fake)


def test_only_safe_links_on_the_same_site_are_visited(tmp_path, monkeypatch):
    use_checks(monkeypatch, lambda context: Outcome())
    routes = {
        "/": (200, HTML, PAGE),
        "/about": (200, HTML, "<html>about"),
        "/app.js": (200, JS, 'import("./later.js");import("https://evil.test/a.js")'),
        "/later.js": (200, JS, "1"),
    }
    with serve(routes) as site:
        result = scan(tmp_path, site.url)
    assert sorted(site.paths) == ["/", "/about", "/app.js", "/later.js"]
    assert {method for method, _, _ in site.requests} == {"GET"}
    assert [url.rsplit("/", 1)[1] for url in result["coverage"]["scripts"]] == ["app.js", "later.js"]
    assert any("other hosts" in note for note in result["coverage"]["notes"])


def test_action_paths_are_recognised_without_catching_similar_words():
    assert all(map(looks_like_action, ("/logout", "/log-out", "/api/deleteUser", "/users/delete_all", "/SIGN-OUT")))
    assert not any(map(looks_like_action, ("/about", "/credits", "/payments", "/blog/updates", "/outlook")))


def test_a_refused_target_saves_nothing(tmp_path):
    settings = settings_for(tmp_path)
    with pytest.raises(ScopeError):
        run_scan("https://example.com/", settings)
    assert not settings.scans_dir.exists()


def test_an_unreachable_site_is_a_failed_scan_and_never_a_pass(tmp_path, monkeypatch):
    use_checks(monkeypatch, lambda context: pytest.fail("must not run"))
    with serve({}) as site:
        pass
    result = scan(tmp_path, site.url)
    assert result["scan"]["status"] == "failed" and "Nothing is answering" in result["scan"]["error"]
    assert [c["status"] for c in result["checks"]] == ["could_not_check"]


@pytest.mark.parametrize("status", [500, 503, 429])
def test_a_broken_start_page_is_a_failed_scan(tmp_path, status):
    with serve({"/": (status, HTML, "oops")}) as site:
        assert scan(tmp_path, site.url)["scan"]["status"] == "failed"


def test_a_check_that_fails_says_couldnt_check_and_the_others_still_run(tmp_path, monkeypatch):
    def broken(context):
        raise RuntimeError("bug")

    def offline(context):
        raise FetchError("timeout", "too slow")

    use_checks(monkeypatch, broken, offline, lambda context: Outcome())
    with serve({"/": (200, HTML, "<html>")}) as site:
        result = scan(tmp_path, site.url)
    assert [c["status"] for c in result["checks"]] == ["could_not_check", "could_not_check", "nothing_to_check"]
    assert result["scan"]["status"] == "incomplete"


def test_the_saved_files_match_the_result(tmp_path):
    with serve({"/": (200, HTML, "<html>")}) as site:
        finished = run_scan(site.url, settings_for(tmp_path), client_options=FAST)
    assert json.loads((finished.folder / "result.json").read_text("utf-8")) == finished.result
    assert finished.report.read_text("utf-8").startswith("<!doctype html>")
    listed = storage.list_scans(tmp_path / "scans")
    assert [item["scan"]["id"] for item in listed] == [finished.result["scan"]["id"]]


@pytest.mark.parametrize("scan_id", ["../secret", "..", "", "20260101-000000-abcdef/..", "/etc/passwd", "20260101-000000-ABCDEF"])
def test_scan_ids_cannot_point_outside_the_scans_folder(tmp_path, scan_id):
    with pytest.raises(WaptError, match="valid scan id"):
        storage.load_scan(tmp_path, scan_id)


def test_damaged_and_foreign_results_are_skipped_in_the_list(tmp_path):
    for number, text in enumerate(("{", "[]", '{"format": "other"}', '{"format": "wapt-result", "format_version": "9.0"}')):
        folder = tmp_path / f"20260101-00000{number}-abcdef"
        folder.mkdir()
        (folder / "result.json").write_text(text, "utf-8")
        with pytest.raises(WaptError):
            storage.load_scan(tmp_path, folder.name)
    assert storage.list_scans(tmp_path) == []


def test_command_line_exit_codes_and_messages(tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert main(["--scope", "missing.toml", "scan", "http://localhost:3000"]) == 2 and "No scope file" in capsys.readouterr().err
    settings_for(tmp_path, extra="[limits]\nrequests_per_second = 10\n")
    assert main(["scan", "http://example.com"]) == 2 and "not in the scope file" in capsys.readouterr().err
    with serve({"/": (200, HTML, "<html>")}) as site:
        assert main(["scan", site.url]) == 0 and "report.html" in capsys.readouterr().out
    assert main(["scan", site.url]) == 3
    assert main(["history"]) == 0 and "failed" in capsys.readouterr().out
    assert main(["token", "localhost"]) == 2
    assert main(["token", "https://my.example/"]) == 0 and "isn't in scope.toml yet" in capsys.readouterr().out
    assert main(["scope"]) == 0 and main(["rules"]) == 0


def test_every_rule_belongs_to_a_real_check():
    from wapt.rulebook import load_rules

    from wapt.source import CHECKS

    known = {check.id for check in checks.all_checks()} | {check_id for check_id, _, _ in CHECKS}
    assert {rule.check for rule in load_rules().rules.values()} == known
