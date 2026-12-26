"""Pages to skip: never opened, by any part of a scan, however the address is written."""

import json
from pathlib import Path

import jsonschema
import pytest
from helpers import FAST, HTML, JS, check, serve, settings_for

from wapt.engine import run_scan
from wapt.errors import ConfigError, SkippedPageError
from wapt.preferences import Preferences, load_preferences, save_preferences
from wapt.report import render_report
from wapt.skip import is_skipped, read_entry

SCHEMA = json.loads((Path(__file__).parent.parent / "docs" / "results.schema.json").read_text("utf-8"))


@pytest.mark.parametrize("typed, kept", [
    ("/admin", "/admin"), ("admin", "/admin"), (" /admin/* ", "/admin"), ("https://myapp.example/admin?x=1#y", "/admin"),
    ("myapp.example/admin", "/admin"), ("localhost:3000/a/b/", "/a/b"), ("/old.php", "/old.php"), ("old.php", "/old.php"),
])  # fmt: skip
def test_what_people_type_is_understood(typed, kept):
    assert read_entry(typed) == kept


@pytest.mark.parametrize("typed", ["", "/", "https://myapp.example", "/*", "/a b", "/a/*/b", "/x/..", "a" * 501])
def test_what_would_skip_everything_or_makes_no_sense_is_refused(typed):
    with pytest.raises(ConfigError):
        read_entry(typed)


@pytest.mark.parametrize("path", ["/admin", "/admin/", "/admin/users", "/ADMIN", "//admin", "/%61dmin", "/%2561dmin", "/x/../admin", "/./admin", "/admin;id=1/x", "\\admin"])
def test_other_spellings_of_a_page_are_skipped_too(path):
    assert is_skipped(path, ["/Admin"])


@pytest.mark.parametrize("path", ["/", "/administrator", "/users/admin", "/adm"])
def test_other_pages_are_not_skipped(path):
    assert not is_skipped(path, ["/admin"])


def run(tmp_path, address, **chosen):
    return run_scan(address, settings_for(tmp_path), preferences=Preferences(**chosen), client_options=FAST).result


def test_no_part_of_a_scan_opens_a_skipped_page(tmp_path):
    routes = {
        "/": (200, HTML, '<a href="/admin">a</a><a href="/go">b</a><a href="/ok">c</a><script src="/private/x.js"></script><script src="/app.js"></script>'),
        "/go": (302, [("Location", "/admin/home")], ""), "/ok": (200, HTML, "<html>"), "/admin": (200, HTML, "<html>"),
        "/app.js": (200, JS, 'fetch("/api/secret/list"); fetch("/api/open"); import("/private/y.js")'),
    }  # fmt: skip
    with serve(routes) as site:
        result = run(tmp_path, site.url, skip_pages=("/admin", "/private", "/api/secret", "/.env"))
    assert {"/", "/go", "/ok", "/app.js", "/api/open"} <= set(site.paths)
    assert not [path for path in site.paths if path.startswith(("/admin", "/private", "/api/secret")) or path == "/.env"]
    said = {name: " ".join(check(result, name)["gaps"]) for name in ("headers", "secrets", "cors", "files")}
    assert "/admin, /go" in said["headers"] and "/private/x.js" in said["secrets"] and "/api/secret/list" in said["cors"] and "/.env" in said["files"]
    assert result["scan"]["status"] == "complete"  # it did what it was told; nothing went wrong
    jsonschema.validate(result, SCHEMA)


def test_a_skipped_start_page_is_refused_before_anything_is_sent(tmp_path):
    with serve({"/admin": (200, HTML, "<html>")}) as site, pytest.raises(SkippedPageError, match="pages to skip"):
        run(tmp_path, f"{site.url}/admin", skip_pages=("/admin",))
    assert site.paths == []


def test_checks_that_are_off_send_nothing_and_are_named_in_the_report(tmp_path):
    with serve({"/": (200, HTML, "<html>")}) as site:
        result = run(tmp_path, site.url, checks={"files": False})
    assert "/.env" not in site.paths and "files" not in [c["id"] for c in result["checks"]]
    assert "Turned off in Settings, so not checked: Exposed files." in render_report(result)


def test_settings_from_before_still_open_and_damaged_ones_are_refused(tmp_path):
    file = tmp_path / "settings.json"
    file.write_text('{"usual_scan": "deep", "requests_per_second": 3}', "utf-8")
    old = load_preferences(file)
    assert old.usual_scan == "deep" and old.checks == {} and old.skip_pages == () and old.outside_lookups is False
    save_preferences(file, Preferences(checks={"cors": False}, skip_pages=("/a",), outside_lookups=True))
    assert load_preferences(file) == Preferences(checks={"cors": False}, skip_pages=("/a",), outside_lookups=True)
    for wrong in ({"checks": []}, {"checks": {"cors": "no"}}, {"skip_pages": "/a"}, {"skip_pages": [1]}, {"outside_lookups": 1}):
        file.write_text(json.dumps(wrong), "utf-8")
        with pytest.raises(ConfigError):
            load_preferences(file)
