"""Looking at one problem again: fixed only if WAPT really looked at the same place and it was gone."""

import pytest
from helpers import FAST, HTML, scan, serve, settings_for

from wapt.engine import check_again
from wapt.errors import NotInScopeError, OwnershipError, WaptError
from wapt.preferences import Preferences, save_preferences

ENV = (200, [("Content-Type", "text/plain")], "DB_PASSWORD=hunter2hunter2\nDEBUG=false\n")
PAGE = (200, HTML, "<h1>Hi</h1>")


def one(result, rule):
    return next(f["id"] for f in result["findings"] if f["rule_id"] == rule)


def again(tmp_path, result, rule):
    return check_again(result, one(result, rule), settings_for(tmp_path), client_options=FAST)


def test_still_there_then_fixed_and_nothing_is_saved(tmp_path):
    routes = {"/": PAGE, "/.env": ENV}
    with serve(routes) as site:
        result = scan(tmp_path, site.url)
        saved = sorted((tmp_path / "scans").rglob("*"))
        assert again(tmp_path, result, "FILES-001") == {"state": "still_there", "why": None, "also": []}
        del routes["/.env"]
        site.requests.clear()
        assert again(tmp_path, result, "FILES-001") == {"state": "fixed", "why": None, "also": []}
    assert "/.git/HEAD" in site.paths and not any("Origin" in headers for _, _, headers in site.requests)  # only the check it came from
    assert sorted((tmp_path / "scans").rglob("*")) == saved


def test_a_fix_that_causes_another_problem_is_not_just_called_fixed(tmp_path):
    routes = {"/": PAGE}
    with serve(routes) as site:
        result = scan(tmp_path, site.url)
        routes["/"] = (200, [*HTML, ("Content-Security-Policy", "default-src *; script-src * 'unsafe-inline'")], "<h1>Hi</h1>")
        answer = again(tmp_path, result, "HEADERS-001")
    assert answer["state"] == "fixed" and len(answer["also"]) == 1


def test_changed_evidence_is_still_the_same_problem(tmp_path):
    routes = {"/": (200, [*HTML, ("Set-Cookie", "session=abc; Path=/")], "x")}
    with serve(routes) as site:
        result = scan(tmp_path, site.url)
        routes["/"] = (200, [*HTML, ("Set-Cookie", "session=other; Path=/; Max-Age=60")], "x")
        rule = next(f["rule_id"] for f in result["findings"] if f["rule_id"].startswith("COOKIES"))
        assert again(tmp_path, result, rule)["state"] == "still_there"


def test_a_site_that_is_down_or_a_page_that_is_gone_is_never_called_fixed(tmp_path):
    routes = {"/": (200, HTML, '<a href="/bad">x</a>'), "/bad": (200, [*HTML, ("Set-Cookie", "session=abc123; Path=/")], "x")}
    with serve(routes) as site:
        result = scan(tmp_path, site.url)
        routes["/"] = PAGE  # the link to the page with the problem is gone
        rule = next(f["rule_id"] for f in result["findings"] if f["rule_id"].startswith("COOKIES"))
        assert again(tmp_path, result, rule)["state"] == "unknown"
    answer = again(tmp_path, result, "HEADERS-001")
    assert answer["state"] == "unknown" and "couldn't do this check" in answer["why"]


def test_it_works_for_a_check_that_was_turned_off_since_and_still_follows_the_skip_list(tmp_path):
    with serve({"/": PAGE, "/.env": ENV}) as site:
        result = scan(tmp_path, site.url)
        file = settings_for(tmp_path).preferences_file
        save_preferences(file, Preferences(checks={"files": False}))
        assert again(tmp_path, result, "FILES-001")["state"] == "still_there"
        save_preferences(file, Preferences(skip_pages=("/.env",)))
        assert again(tmp_path, result, "FILES-001")["state"] == "unknown"


def test_a_site_that_is_not_allowed_any_more_is_refused(tmp_path):
    with serve({"/": PAGE}) as site:
        result = scan(tmp_path, site.url)
    finding = one(result, "HEADERS-001")
    result["scan"]["target"] = "https://myapp.example/"
    with pytest.raises(NotInScopeError):
        check_again(result, finding, settings_for(tmp_path), client_options=FAST)
    with pytest.raises(OwnershipError):
        check_again(result, finding, settings_for(tmp_path, "myapp.example"), client_options={**FAST, "txt_lookup": lambda name: []})
    with pytest.raises(WaptError):
        check_again(result, "NOPE-001-00000000", settings_for(tmp_path), client_options=FAST)
