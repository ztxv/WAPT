import json

import pytest
from fastapi.testclient import TestClient
from helpers import HTML, serve, settings_for

from wapt.api.app import ADDRESS, create_app, make_server
from wapt.api.guard import TOKEN_HEADER
from wapt.cli import main
from wapt.errors import WaptError
from wapt.storage import scan_folder

BASE = "http://127.0.0.1:8787"


@pytest.fixture
def web(tmp_path):
    folder = tmp_path / "web"
    (folder / "assets").mkdir(parents=True)
    (folder / "index.html").write_text("<html>dashboard", "utf-8")
    (folder / "assets" / "app.js").write_text("1", "utf-8")
    return folder


@pytest.fixture
def api(tmp_path, web):
    app = create_app(settings_for(tmp_path, extra="[limits]\nrequests_per_second = 10\n"), 8787, web)
    client = TestClient(app, base_url=BASE)
    client.guard = app
    client.jobs = app.app.state.jobs
    return client


def start(api, address, **headers):
    return api.post("/api/scans", json={"address": address}, headers={TOKEN_HEADER: api.guard.token, **headers})


def run(api, address):
    reply = start(api, address)
    assert reply.status_code == 202, reply.text
    api.jobs.wait()
    return reply.json()["id"]


# -- keeping other websites out ------------------------------------------------------------


@pytest.mark.parametrize("host", ["evil.test", "evil.test:8787", "127.0.0.1", "127.0.0.1:80", "localhost.evil.test:8787", ""])
@pytest.mark.parametrize("path", ["/", "/plain", "/api/session", "/api/scans"])
def test_other_host_names_are_refused(api, host, path):
    assert api.get(path, headers={"Host": host}).status_code == 403


@pytest.mark.parametrize("origin", ["https://evil.test", "http://localhost:3000", "http://127.0.0.1", "null", "https://127.0.0.1:8787"])
def test_other_origins_are_refused_even_with_the_token(api, origin):
    assert api.get("/api/session", headers={"Origin": origin}).status_code == 403
    assert start(api, "http://localhost:1/", Origin=origin).status_code == 403


@pytest.mark.parametrize("site", ["cross-site", "same-site"])
def test_browser_requests_from_other_sites_are_refused(api, site):
    assert api.get("/api/session", headers={"Sec-Fetch-Site": site}).status_code == 403
    assert api.get("/", headers={"Sec-Fetch-Site": site}).status_code == 200  # following a link here is fine


def test_the_dashboard_itself_is_allowed(api):
    for host in ("127.0.0.1:8787", "localhost:8787"):
        headers = {"Host": host, "Origin": f"http://{host}", "Sec-Fetch-Site": "same-origin"}
        assert api.get("/api/session", headers=headers).status_code == 200


@pytest.mark.parametrize("token", [None, "", "wrong", "é"])
def test_starting_a_scan_needs_the_session_token(api, token):
    headers = {} if token is None else {TOKEN_HEADER: token.encode("latin-1")}
    reply = api.post("/api/scans", json={"address": "http://localhost:1/"}, headers=headers)
    assert reply.status_code == 403 and "session token" in reply.json()["detail"]
    assert api.get("/api/scans").json() == {"scans": [], "running": None}


def test_each_run_has_a_new_token_and_no_cors_headers(api, tmp_path, web):
    other = create_app(settings_for(tmp_path), 8787, web)
    assert len(api.guard.token) > 40 and api.guard.token != other.token
    reply = api.get("/api/session", headers={"Origin": BASE})
    assert not [name for name in reply.headers if name.startswith("access-control")]


def test_headers_sent_twice_are_refused(api):
    assert api.guard.refusal("GET", "/", {"host": ["127.0.0.1:8787", "evil.test"]})


# -- the engine's rules still apply --------------------------------------------------------


@pytest.mark.parametrize("address", ["https://example.com/", "http://127.0.0.1:3000/", "file:///etc/passwd", "http://localhost@evil.test/"])
def test_the_api_cannot_get_around_the_scope_file(api, address):
    assert start(api, address).status_code == 403
    assert api.get("/api/scans").json()["scans"] == []


def test_the_api_cannot_get_around_ownership(tmp_path, web, monkeypatch):
    monkeypatch.setattr("socket.getaddrinfo", lambda *a, **k: pytest.fail("no lookups before the token exists"))
    app = create_app(settings_for(tmp_path, "myapp.example"), 8787, web)
    api = TestClient(app, base_url=BASE)
    api.guard, api.jobs = app, app.app.state.jobs
    job = api.get(f"/api/scans/{run(api, 'https://myapp.example/')}/progress").json()
    assert job["state"] == "refused" and "python -m wapt token myapp.example" in job["message"]


def test_nothing_in_the_api_can_change_the_scope_file(api, tmp_path):
    before = (tmp_path / "scope.toml").read_text("utf-8")
    for method in ("post", "put", "patch", "delete"):
        reply = getattr(api, method)("/api/scope", headers={TOKEN_HEADER: api.guard.token})
        assert reply.status_code == 405
    assert (tmp_path / "scope.toml").read_text("utf-8") == before
    assert api.get("/api/scope").json()["sites"] == [{"host": "localhost", "name": "localhost", "url": None, "local": True}]


# -- running scans -------------------------------------------------------------------------


def test_a_scan_from_start_to_finish(api):
    with serve({"/": (200, HTML, "<html>")}) as site:
        scan_id = run(api, site.url)
    progress = api.get(f"/api/scans/{scan_id}/progress").json()
    assert progress["state"] == "finished" and progress["step"] == progress["total"]
    api.jobs._jobs.clear()  # as if the dashboard had been restarted
    assert api.get(f"/api/scans/{scan_id}/progress").json()["state"] == "finished"
    result = api.get(f"/api/scans/{scan_id}").json()
    assert result["scan"]["id"] == scan_id and result["findings"]
    assert [item["scan"]["id"] for item in api.get("/api/scans").json()["scans"]] == [scan_id]
    assert "HEADERS-001" in api.get(f"/reports/{scan_id}").text
    assert f"/reports/{scan_id}" in api.get("/plain").text


def test_only_one_scan_runs_at_a_time(api, monkeypatch):
    import threading

    release = threading.Event()
    monkeypatch.setattr("wapt.api.jobs.run_scan", lambda *a, **k: release.wait(10))
    first = start(api, "http://localhost:1/")
    second = start(api, "http://localhost:1/")
    running = api.get("/api/scans").json()["running"]
    release.set()
    api.jobs.wait()
    assert (first.status_code, second.status_code) == (202, 409) and running["id"] == first.json()["id"]
    assert api.get("/api/scans").json()["running"] is None


def test_a_crash_is_reported_without_details(api, monkeypatch):
    def broken(*args, **kwargs):
        raise RuntimeError("private detail")

    monkeypatch.setattr("wapt.api.jobs.run_scan", broken)
    job = api.get(f"/api/scans/{run(api, 'http://localhost:1/')}/progress").json()
    assert job["state"] == "crashed" and "private detail" not in json.dumps(job)


@pytest.mark.parametrize("scan_id", ["20260101-000000-abcdef", "nope", "..%2f..%2fscope.toml", "%2e%2e"])
def test_unknown_scans_are_not_found(api, scan_id):
    for path in (f"/api/scans/{scan_id}", f"/api/scans/{scan_id}/progress", f"/reports/{scan_id}"):
        assert api.get(path).status_code == 404


def test_keys_are_masked_in_every_answer(tmp_path, demos, web):
    from wapt.demo import fake_keys

    settings = settings_for(tmp_path, extra="[limits]\nrequests_per_second = 10\n")
    app = create_app(settings, 8787, web)
    api = TestClient(app, base_url=BASE)
    api.guard, api.jobs = app, app.app.state.jobs
    scan_id = run(api, demos["insecure"].http_url)
    text = "".join(api.get(p).text for p in (f"/api/scans/{scan_id}", "/api/scans", f"/reports/{scan_id}", "/plain"))
    assert "sk_live_****" in text and fake_keys.STRIPE_SECRET not in text and fake_keys.OPENAI not in text


# -- pages ---------------------------------------------------------------------------------


def test_the_dashboard_is_served_when_it_has_been_built(api):
    assert "dashboard" in api.get("/").text
    assert api.get("/assets/app.js").headers["content-type"].startswith("text/javascript")
    assert api.get("/assets/..%2f..%2fscope.toml").status_code == 404


def test_without_the_dashboard_you_are_sent_to_the_plain_view(tmp_path):
    api = TestClient(create_app(settings_for(tmp_path), 8787, tmp_path / "missing"), base_url=BASE)
    reply = api.get("/", follow_redirects=False)
    assert reply.status_code == 307 and reply.headers["location"] == "/plain"
    text = api.get("/plain").text
    assert "files are missing" in text and "<script" not in text and str((tmp_path / "scans").resolve()) in text


def test_the_plain_view_escapes_what_it_shows(api, tmp_path):
    with serve({"/": (200, HTML, "<html>")}) as site:
        scan_id = run(api, site.url)
    path = scan_folder(tmp_path / "scans", scan_id) / "result.json"
    data = json.loads(path.read_text("utf-8"))
    data["scan"]["target"] = "http://localhost/<script>alert(1)</script>"
    path.write_text(json.dumps(data), "utf-8")
    assert "<script" not in api.get("/plain").text


def test_the_automatic_documentation_pages_are_off(api):
    for path in ("/docs", "/redoc", "/openapi.json"):
        assert api.get(path).status_code == 404


def test_it_listens_on_this_computer_only_and_reports_a_busy_port(tmp_path):
    server, listener = make_server(settings_for(tmp_path), 0)
    try:
        listener.listen()
        assert ADDRESS == "127.0.0.1" and listener.getsockname()[0] == "127.0.0.1"
        with pytest.raises(WaptError, match="already in use"):
            make_server(settings_for(tmp_path), listener.getsockname()[1])
    finally:
        listener.close()


def test_the_serve_command_stops_on_a_missing_scope_file(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    assert main(["serve"]) == 2 and "No scope file" in capsys.readouterr().err


# -- comparing -----------------------------------------------------------------------------


@pytest.fixture
def site():
    with serve({"/": (200, HTML, "<h1>Hi</h1>")}) as web:
        yield f"http://localhost:{web.port}/"


def test_comparing_two_scans(api, site):
    first, second = (run(api, site) for _ in range(2))
    comparison = api.get("/api/compare", params={"older": first, "newer": second}).json()
    assert comparison["summary"]["still_there"] and not comparison["summary"]["fixed"] and not comparison["summary"]["new"]
    assert api.get("/api/compare").json()["summary"] == comparison["summary"]


def test_comparisons_that_make_no_sense_are_refused(api, site):
    assert api.get("/api/compare").status_code == 404
    scan_id = run(api, site)
    assert api.get("/api/compare", params={"older": "../../x", "newer": scan_id}).status_code == 404
    reply = api.get("/api/compare", params={"older": scan_id, "newer": scan_id})
    assert reply.status_code == 400 and "same scan" in reply.json()["detail"]
    assert api.get("/api/compare", headers={"Host": "evil.example"}).status_code == 403
