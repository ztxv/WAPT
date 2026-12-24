import pytest
from helpers import HTML, check, pretend_remote, rule_ids, scan, serve

from wapt.checks.cookies import parse_cookie


def test_the_insecure_demo_is_caught_and_the_fixed_one_is_quiet(demo_results):
    found = {r for r in rule_ids(demo_results["insecure"]) if r.startswith(("COOKIES", "HTTPS"))}
    assert found == {"COOKIES-001", "COOKIES-002", "COOKIES-003", "COOKIES-004", "HTTPS-001"}
    assert check(demo_results["fixed"], "cookies")["status"] == "passed"
    assert check(demo_results["fixed"], "https")["status"] == "passed"
    assert "demo-session-value" not in str(demo_results)


def remote(tmp_path, routes, cookies=()):
    """Scan a pretend public site over plain HTTP, so the rules that skip localhost apply."""
    routes = {"/": (200, [*HTML, *(("Set-Cookie", c) for c in cookies)], "<html>"), **routes}
    with serve(routes) as site:
        from wapt.ownership import create_token, proof_text

        token = create_token("myapp.example", tmp_path / "tokens.json")
        options = {**pretend_remote(site.port), "txt_lookup": lambda name: [proof_text(token)]}
        from helpers import settings_for

        from wapt.engine import run_scan

        settings = settings_for(tmp_path, "myapp.example", "www.myapp.example")
        return run_scan("http://myapp.example/", settings, client_options=options).result


@pytest.mark.parametrize(
    "cookie, expected",
    [
        ("sid=1; Secure; HttpOnly; SameSite=Lax", set()),
        ("sid=1; secure; httponly; samesite=STRICT", set()),
        ("connect.sid=1", {"COOKIES-001", "COOKIES-002", "COOKIES-003"}),
        ("PHPSESSID=1; HttpOnly; SameSite=Lax", {"COOKIES-001"}),
        ("auth_token=1; Secure; SameSite=Lax", {"COOKIES-002"}),
        ("auth_token=1; Secure; HttpOnly; SameSite=None", {"COOKIES-003"}),
        ("auth_token=1; Secure; HttpOnly; SameSite=Whatever", {"COOKIES-003"}),
        ("theme=dark", {"COOKIES-004"}),
        ("theme=dark; Secure; SameSite=None", set()),
        ("csrf_token=1; Secure; SameSite=Lax", set()),  # meant to be read by scripts
        ("inside=1; Secure; SameSite=Lax", set()),
        ("sid=; Path=/", set()),  # being deleted
        ("sid=gone; Max-Age=0", set()),
        ("nonsense", set()),
    ],
)
def test_cookie_flags(tmp_path, cookie, expected):
    assert {r for r in rule_ids(remote(tmp_path, {}, [cookie])) if r.startswith("COOKIES")} == expected


def test_cookie_values_and_expiry_dates_are_left_out():
    cookie = parse_cookie('sid="abc"; Expires=Wed, 01 Jan 2031 00:00:00 GMT; Path=/; HttpOnly')
    assert cookie.shown == "Set-Cookie: sid=****; Path=/; HttpOnly"


def test_the_secure_flag_is_not_judged_on_a_local_http_app(tmp_path):
    with serve({"/": (200, [*HTML, ("Set-Cookie", "sid=1; HttpOnly; SameSite=Lax")], "<html>")}) as site:
        result = check(scan(tmp_path, site.url), "cookies")
    assert result["status"] == "partly_checked" and "Secure flag wasn't checked" in result["gaps"][-1]


def test_cookies_set_during_a_redirect_are_seen(tmp_path):
    routes = {"/": (302, [("Location", "/home"), ("Set-Cookie", "sid=1")], ""), "/home": (200, HTML, "<html>")}
    with serve(routes) as site:
        assert "COOKIES-002" in rule_ids(scan(tmp_path, site.url))


# -- HTTP to HTTPS -------------------------------------------------------------------------


def test_a_site_that_stays_on_http_is_reported(tmp_path):
    assert "HTTPS-001" in rule_ids(remote(tmp_path, {}))


def https_outcome(tmp_path, answers, **options):
    """Run only this check, with plain HTTP giving these answers in turn."""
    from wapt.checks import Context
    from wapt.checks.https import run
    from wapt.client import Response
    from wapt.rulebook import load_rules
    from wapt.scope import load_scope
    from helpers import write_scope
    from wapt.urls import parse_url

    class Client:
        target = parse_url(options.get("target", "https://myapp.example/"))

        def fetch(self, url, follow):
            asked.append(str(url))
            answer = answers.pop(0)
            if isinstance(answer, Exception):
                raise answer
            status, location = answer
            return Response(url, status, (("Location", location),) if location else ())

        def check_allowed(self, url):
            load_scope(write_scope(tmp_path, "myapp.example", "www.myapp.example")).require(url)

    asked = []
    return run(Context(Client(), None, load_rules(), options.get("http_port"))), asked


@pytest.mark.parametrize(
    "answers, status",
    [
        ([(301, "https://myapp.example/")], "passed"),
        ([(301, "https://elsewhere.example/")], "passed"),
        ([(301, "http://www.myapp.example/"), (308, "https://www.myapp.example/")], "passed"),
        ([(301, "/home"), (200, None)], "findings"),
        ([(404, None)], "passed"),
        ([(503, None)], "could_not_check"),
        ([(302, "http://elsewhere.example/")], "could_not_check"),
        ([(302, "/")] * 5, "could_not_check"),
    ],
)
def test_redirects(tmp_path, answers, status):
    outcome, asked = https_outcome(tmp_path, answers)
    assert outcome.status == status and asked[0] == "http://myapp.example/"


def test_a_closed_port_passes_but_a_timeout_does_not(tmp_path):
    from wapt.errors import FetchError

    assert https_outcome(tmp_path, [FetchError("refused", "x")])[0].status == "passed"
    assert https_outcome(tmp_path, [FetchError("timeout", "x")])[0].status == "could_not_check"


@pytest.mark.parametrize("target", ["http://localhost:3000/", "https://localhost:3000/"])
def test_local_apps_are_marked_as_not_applicable(tmp_path, target):
    outcome, asked = https_outcome(tmp_path, [], target=target)
    assert outcome.status == "not_applicable" and asked == []
