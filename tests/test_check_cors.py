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
    assert {path for path in site.paths if path.startswith("/api")} == {"/api/me"}
    assert {method for method, _, _ in site.requests} == {"GET"}
    origins = {headers["Origin"] for _, _, headers in site.requests if "Origin" in headers}
    assert origins == {STRANGER, "http://localhost.wapt-cors-check.example", "null"}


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
