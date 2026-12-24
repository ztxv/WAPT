import pytest
from helpers import HTML, JS, check, rule_ids, scan, serve

from wapt.checks.cors import STRANGER

PAGE = (200, HTML, '<html><script src="/a.js"></script>')
ALLOW, CREDENTIALS = "Access-Control-Allow-Origin", ("Access-Control-Allow-Credentials", "true")


def cors(tmp_path, answer, script='fetch("/api/me")', page=PAGE):
    """Scan a site whose /api/me decides its CORS headers with `answer(origin)`."""

    def me(headers):
        origin = headers.get("Origin")
        return 200, answer(origin) if origin else [], "{}"

    with serve({"/": page, "/a.js": (200, JS, script), "/api/me": me}) as site:
        result = scan(tmp_path, site.url)
    return {r for r in rule_ids(result) if r.startswith("CORS")}, check(result, "cors"), site


def test_the_insecure_demo_is_caught_and_the_fixed_one_is_quiet(demo_results):
    found = {f["rule_id"]: f["location"] for f in demo_results["insecure"]["findings"] if f["check"] == "cors"}
    assert found["CORS-001"].endswith("/api/notes") and found["CORS-003"].endswith("/api/status") and len(found) == 2
    assert check(demo_results["fixed"], "cors")["status"] == "passed"


@pytest.mark.parametrize(
    "answer, expected",
    [
        (lambda o: [(ALLOW, o), CREDENTIALS], {"CORS-001"}),
        (lambda o: [(ALLOW, o), CREDENTIALS] if o.startswith("http://localhost") else [], {"CORS-001"}),
        (lambda o: [(ALLOW, "null"), CREDENTIALS], {"CORS-002"}),
        (lambda o: [(ALLOW, "*")], {"CORS-003"}),
        (lambda o: [(ALLOW, "*"), CREDENTIALS], {"CORS-003"}),  # browsers refuse this pairing
        (lambda o: [(ALLOW, o)], {"CORS-003"}),
        (lambda o: [(ALLOW, "https://myapp.example"), CREDENTIALS], set()),
        (lambda o: [], set()),
    ],
)
def test_each_kind_of_cors_setting(tmp_path, answer, expected):
    assert cors(tmp_path, answer)[0] == expected


def test_an_open_setting_on_an_ordinary_page_is_not_reported(tmp_path):
    """Several hosting services send * for every static page, and those are public anyway."""
    page = (200, [*HTML, (ALLOW, "*")], "<html>")
    assert cors(tmp_path, lambda o: [], page=page)[0] == set()


def test_only_reading_requests_to_harmless_addresses_are_sent(tmp_path):
    script = 'a("/api/me");b("/api/users/delete");c(`/api/x/${id}`);d("https://evil.test/api/y");e("/api/logout")'
    _, _, site = cors(tmp_path, lambda o: [], script)
    assert {path for path in site.paths if path.startswith("/api")} == {"/api/me", "/api/x"}
    assert {method for method, _, _ in site.requests} == {"GET"}
    origins = {headers["Origin"] for _, _, headers in site.requests if "Origin" in headers}
    assert origins == {STRANGER, "http://localhost.wapt-cors-check.example", "null"}


def test_an_api_behind_a_template_string_is_found(tmp_path):
    """TabSplit: every website could read its API with the visitor's login, and WAPT said "Passed"."""
    build = 'async function Cs(e,{method:t="GET"}={}){return(await fetch(`/api${e}`,{method:t})).json()}'

    def api(headers):
        origin = headers.get("Origin")
        return 404, [("Content-Type", "application/json"), *([(ALLOW, origin), CREDENTIALS] if origin else [])], "{}"

    with serve({"/": PAGE, "/a.js": (200, JS, build), "/api": api}) as site:
        result = scan(tmp_path, site.url)
    [finding] = [f for f in result["findings"] if f["rule_id"] == "CORS-001"]
    assert finding["places"] == ["/api"] and "status 404" in finding["evidence"][0]["value"]
    assert "only the start was known" in check(result, "cors")["gaps"][0]


def test_a_known_start_with_safe_answers_is_only_partly_checked(tmp_path):
    routes = {"/": PAGE, "/a.js": (200, JS, "fetch(`/api${path}`)"), "/api": (404, [("Content-Type", "application/json")], "{}")}
    with serve(routes) as site:
        result = check(scan(tmp_path, site.url), "cors")
    assert result["status"] == "partly_checked" and result["looked_at"] == ["/api"]


def test_a_front_end_page_at_the_api_address_proves_nothing(tmp_path):
    """Static hosts answer every address with the app's own page, often with * on it."""
    page = (200, [*HTML, (ALLOW, "*")], '<html><script src="/a.js"></script>')
    with serve({"/": page, "/a.js": (200, JS, 'fetch("/api/notes")'), "/api/notes": page}) as site:
        result = scan(tmp_path, site.url)
    assert not [f for f in result["findings"] if f["check"] == "cors"]
    assert check(result, "cors")["status"] == "nothing_to_check" and "web page" in check(result, "cors")["gaps"][0]


def test_addresses_that_sound_like_actions_are_named_and_not_requested(tmp_path):
    with serve({"/": PAGE, "/a.js": (200, JS, 'fetch("/api/me");fetch("/api/bills/pay")'), "/api/me": (200, [], "{}")}) as site:
        result = check(scan(tmp_path, site.url), "cors")
    assert "/api/bills/pay" not in site.paths and result["status"] == "partly_checked"
    assert "sound like actions: /api/bills/pay" in result["gaps"][0]


def test_the_number_of_addresses_is_limited_and_explained(tmp_path):
    script = " ".join(f'"/api/n{n:02}"' for n in range(15))
    _, result, site = cors(tmp_path, lambda o: [], script)
    assert len({p for p in site.paths if p.startswith("/api/n")}) == 10
    assert result["status"] == "partly_checked" and "15 API addresses were found" in result["gaps"][0]


def test_a_failing_api_is_couldnt_check(tmp_path):
    routes = {"/": PAGE, "/a.js": (200, JS, '"/api/me"'), "/api/me": (500, [], "")}
    with serve(routes) as site:
        result = check(scan(tmp_path, site.url), "cors")
    assert result["status"] == "could_not_check"


def test_running_out_of_requests_is_reported_and_not_hidden(tmp_path):
    from helpers import FAST, settings_for

    from wapt.engine import run_scan

    settings = settings_for(tmp_path, extra="[limits]\nmax_requests = 6\n")
    with serve({"/": (200, HTML, "<html>")}) as site:
        result = run_scan(site.url, settings, client_options=FAST).result
    assert len(site.requests) == 6 and result["scan"]["status"] == "incomplete"
    assert check(result, "files")["status"] == "partly_checked"  # some of the files were tried
    assert check(result, "cors")["status"] == "could_not_check"
