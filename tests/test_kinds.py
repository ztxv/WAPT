"""The three kinds of scan, and what each may do."""

import pytest
from helpers import FAST, HTML, JS, check, rule_ids, scan, serve, settings_for

from wapt.cli import main
from wapt.engine import run_scan
from wapt.errors import WaptError
from wapt.kinds import KINDS, limits_for
from wapt.preferences import Preferences, save_preferences
from wapt.scope import load_scope

BIG = {f"/{n}": (200, HTML, f'<a href="/{n + 1}">next</a>') for n in range(60)}
SITE = {"/": (200, HTML, '<a href="/1">one</a><script src="/app.js"></script>'), "/app.js": (200, JS, "1"), **BIG}


def test_light_reads_the_first_page_and_nothing_else(tmp_path):
    with serve(SITE) as site:
        result = scan(tmp_path, site.url, kind="light")
    assert [c["id"] for c in result["checks"]] == ["headers", "cookies", "https"] and result["scan"]["kind"] == "light"
    assert set(site.paths) == {"/"} and len(site.paths) <= 20


@pytest.mark.parametrize("kind, pages", [("light", 1), ("standard", 10), ("deep", 25)])
def test_each_kind_has_its_own_limits(tmp_path, kind, pages):
    with serve(SITE) as site:
        result = scan(tmp_path, site.url, kind=kind)
    assert len(result["coverage"]["pages"]) == pages and result["coverage"]["requests_sent"] <= KINDS[kind].max_requests


def test_no_kind_can_go_above_the_scope_file_or_the_fixed_maximums(tmp_path):
    low = load_scope(settings_for(tmp_path, extra="[limits]\nmax_pages = 3\nmax_requests = 15\nrequests_per_second = 2\n").scope_file)
    limits = limits_for(KINDS["deep"], low, 10)
    assert (limits.max_pages, limits.max_requests, limits.requests_per_second) == (3, 15, 2)
    free = load_scope(settings_for(tmp_path).scope_file)
    assert limits_for(KINDS["deep"], free, 99).requests_per_second == 10
    assert limits_for(KINDS["light"], load_scope(settings_for(tmp_path, extra="[limits]\nmax_pages = 20\n").scope_file)).max_pages == 1


def test_deep_looks_for_more_files_and_standard_says_nothing_about_them(tmp_path):
    dump = "-- MySQL dump 10.13\nCREATE TABLE users (id int);\nINSERT INTO users VALUES (1);\n"
    with serve({"/": (200, HTML, "<html>"), "/database.sql": (200, [("Content-Type", "text/plain")], dump)}) as site:
        standard, deep = (scan(tmp_path, site.url, kind=kind) for kind in ("standard", "deep"))
    assert len(check(deep, "files")["looked_at"]) > len(check(standard, "files")["looked_at"])
    assert "/database.sql" not in check(standard, "files")["looked_at"]
    assert any(rule.startswith("FILES") for rule in rule_ids(deep)) and not any(rule.startswith("FILES") for rule in rule_ids(standard))


def test_every_check_is_announced_and_then_reported(tmp_path):
    seen = []
    with serve(SITE) as site:
        run_scan(site.url, settings_for(tmp_path), client_options=FAST, on_check=lambda name, outcome: seen.append((name, outcome and outcome.status)))
    names = [name for name, status in seen if status is None]
    assert len(names) == 6 and [name for name, status in seen if status] == names


def test_an_unknown_kind_is_refused(tmp_path):
    with pytest.raises(WaptError, match="light, standard, deep"):
        run_scan("http://localhost:1/", settings_for(tmp_path), kind="attack")


def test_the_scan_command_takes_a_kind_and_follows_the_saved_speed(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    save_preferences(settings_for(tmp_path).preferences_file, Preferences(requests_per_second=10))
    with serve(SITE) as site:
        assert main(["scan", site.url.removeprefix("http://"), "--kind", "light"]) == 0
    assert "Exposed files" not in capsys.readouterr().out and set(site.paths) == {"/"}
