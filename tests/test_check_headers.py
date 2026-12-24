import pytest
from helpers import HTML, check, rule_ids, scan, serve

from wapt.checks.headers import parse_policies, script_gaps

GOOD = {
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
}


def ids(tmp_path, body="<html>", **changes):
    headers = {**GOOD, **{key.replace("_", "-"): value for key, value in changes.items()}}
    with serve({"/": (200, [*HTML, *((k, v) for k, v in headers.items() if v)], body)}) as site:
        return rule_ids(scan(tmp_path, site.url)) & {f"HEADERS-00{n}" for n in range(1, 9)}


def test_the_insecure_demo_is_caught_and_the_fixed_one_is_quiet(demo_results):
    assert {r for r in rule_ids(demo_results["insecure"]) if r.startswith("HEADERS")} == {
        "HEADERS-001", "HEADERS-003", "HEADERS-005", "HEADERS-006", "HEADERS-007",
    }  # fmt: skip
    assert check(demo_results["fixed"], "headers")["status"] == "passed"


def test_one_missing_header_is_reported_once_for_all_pages(demo_results):
    found = [f for f in demo_results["insecure"]["findings"] if f["rule_id"] == "HEADERS-001"]
    assert len(found) == 1
    assert {"label": "Pages affected", "value": "3 of 3: /, /about, /login"} in found[0]["evidence"]


def test_good_headers_are_quiet(tmp_path):
    assert ids(tmp_path) == set()


@pytest.mark.parametrize(
    "changes, expected",
    [
        ({"Content_Security_Policy": None, "X_Frame_Options": "DENY"}, {"HEADERS-001"}),
        ({"Content_Security_Policy": None, "Content_Security_Policy_Report_Only": "default-src 'self'", "X_Frame_Options": "sameorigin"}, {"HEADERS-001"}),
        ({"Content_Security_Policy": "script-src 'unsafe-inline'; frame-ancestors 'self'"}, {"HEADERS-002"}),
        ({"Content_Security_Policy": "frame-ancestors 'self'"}, {"HEADERS-002"}),
        ({"Content_Security_Policy": "script-src *; frame-ancestors *"}, {"HEADERS-002", "HEADERS-005"}),
        ({"Content_Security_Policy": "default-src 'self'", "X_Frame_Options": "ALLOW-FROM https://a.test"}, {"HEADERS-005"}),
        ({"X_Content_Type_Options": "sniff"}, {"HEADERS-006"}),
        ({"Referrer_Policy": None}, {"HEADERS-007"}),
        ({"Referrer_Policy": "made-up"}, {"HEADERS-007"}),
        ({"Referrer_Policy": "unsafe-url"}, {"HEADERS-008"}),
        ({"Referrer_Policy": "unsafe-url, strict-origin"}, set()),
    ],
)  # fmt: skip
def test_each_header_rule(tmp_path, changes, expected):
    assert ids(tmp_path, **changes) == expected


def test_a_policy_in_a_meta_tag_counts_but_cannot_stop_framing(tmp_path):
    meta = """<html><meta http-equiv="Content-Security-Policy" content="default-src 'self'; frame-ancestors 'none'">"""
    assert ids(tmp_path, meta, Content_Security_Policy=None) == {"HEADERS-005"}


@pytest.mark.parametrize(
    "policy, loose",
    [
        ("script-src 'self' https://cdn.test", False),
        ("default-src *; script-src 'self'", False),
        ("script-src 'nonce-abc' 'unsafe-inline'", False),
        ("script-src 'nonce-abc' 'strict-dynamic' https: 'unsafe-inline'", False),
        ("script-src 'none'", False),
        ("script-src 'self' 'unsafe-eval'", True),
        ("SCRIPT-SRC 'self' HTTPS:", True),
        ("default-src 'self' 'unsafe-inline'", True),
        ("img-src 'self'", True),
    ],
)
def test_loose_script_rules(policy, loose):
    assert bool(script_gaps(parse_policies([policy])[0])) is loose


def test_one_strict_policy_out_of_several_is_enough(tmp_path):
    assert ids(tmp_path, Content_Security_Policy="script-src *, script-src 'self'; frame-ancestors 'none'") == set()


@pytest.mark.parametrize(
    "value, expected",
    [
        (None, "HEADERS-003"),
        ("max-age=0", "HEADERS-003"),
        ("includeSubDomains", "HEADERS-003"),
        ("max-age=3600", "HEADERS-004"),
        ("max-age=15552000", None),
        ('includeSubDomains; MAX-AGE="31536000"; preload', None),
    ],
)
def test_hsts(value, expected):
    from wapt.checks.headers import _hsts
    from wapt.client import Response
    from wapt.site import Page
    from wapt.urls import parse_url

    headers = (("Strict-Transport-Security", value),) if value else ()
    page = Page(Response(parse_url("https://localhost/"), 200, headers))
    assert [hit[0] for hit in _hsts(page)] == ([expected] if expected else [])


def test_hsts_is_not_claimed_as_checked_over_plain_http(tmp_path):
    with serve({"/": (200, [*HTML, *GOOD.items()], "<html>")}) as site:
        result = check(scan(tmp_path, site.url), "headers")
    assert result["status"] == "partly_checked" and "HSTS" in result["gaps"][0]


def test_a_page_that_fails_to_load_is_mentioned(tmp_path):
    routes = {"/": (200, [*HTML, *GOOD.items()], '<html><a href="/b">'), "/b": (302, [("Location", "/b")], "")}
    with serve(routes) as site:
        result = check(scan(tmp_path, site.url), "headers")
    assert result["status"] == "partly_checked" and "redirects too many times" in result["problems"][0]
