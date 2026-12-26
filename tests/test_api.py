import contextlib
import json
import time

import pytest
from fastapi.testclient import TestClient
from helpers import HTML, serve, settings_for

from wapt import ownership
from wapt.api.app import ADDRESS, create_app, make_server
from wapt.api.guard import TOKEN_HEADER
from wapt.cli import main
from wapt.engine import run_scan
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


@pytest.fixture
def site():
    with serve({"/": (200, HTML, "<h1>Hi</h1>")}) as web:
        yield f"http://localhost:{web.port}/"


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


def api_for(tmp_path, web, *hosts):
    app = create_app(settings_for(tmp_path, *hosts, extra="[limits]\nrequests_per_second = 10\n"), 8787, web)
    client = TestClient(app, base_url=BASE)
    client.guard, client.jobs = app, app.app.state.jobs
    return client


def test_a_failed_check_again_does_not_forget_a_verified_site(tmp_path, web, monkeypatch):
    api = api_for(tmp_path, web, "app.example")
    ownership.create_token("app.example", tmp_path / "tokens.json")
    ownership.remember_proof(tmp_path / "tokens.json", "app.example", "file")  # verified before DNS became the only way
    lookups = []

    def missing_record(host, settings):
        from wapt.engine import check_ownership

        options = {"txt_lookup": lambda name: lookups.append(name) or [], "resolve": pytest.fail, "connect": pytest.fail}
        return check_ownership(host, settings, client_options=options)

    monkeypatch.setattr("wapt.api.jobs.check_ownership", missing_record)
    reply = send(api, "POST", "/api/sites/app.example/check")
    assert reply.status_code == 403 and reply.json()["reason"] == "not_proven"
    assert lookups == ["_wapt.app.example"]
    assert api.get("/api/scope").json()["sites"][0]["proven"] is True


def test_the_api_cannot_get_around_ownership(tmp_path, web, monkeypatch):
    monkeypatch.setattr("socket.getaddrinfo", lambda *a, **k: pytest.fail("no lookups before the token exists"))
    api = api_for(tmp_path, web, "myapp.example")
    reply = start(api, "https://myapp.example/")
    assert reply.status_code == 403 and reply.json()["reason"] == "not_proven"
    # Even if the queue lets a job through, the engine refuses a site that was never verified.
    monkeypatch.setattr("wapt.ownership.require_previous_proof", lambda *_: None)
    job = api.get(f"/api/scans/{run(api, 'https://myapp.example/')}/progress").json()
    assert job["state"] == "refused" and job["reason"] == "not_proven" and "wapt token myapp.example" in job["message"]
    assert api.get("/api/scope").json()["sites"][0]["proven"] is False


# -- adding sites --------------------------------------------------------------------------


def send(api, method, path, body=None, token=True):
    headers = {TOKEN_HEADER: api.guard.token} if token else {}
    return api.request(method, path, json=body, headers=headers)


CHANGES = [
    ("POST", "/api/sites", {"address": "https://new.example/"}), ("DELETE", "/api/sites/myapp.example", None),
    ("POST", "/api/sites/myapp.example/check", None), ("PUT", "/api/settings", {"usual_scan": "deep"}),
    ("DELETE", "/api/scans/20260101-000000-abcdef", None), ("POST", "/api/scans/20260101-000000-abcdef/restore", None),
    ("POST", "/api/scans", {"address": "http://localhost:1/"}), ("POST", "/api/scans/20260101-000000-abcdef/findings/CORS-001-0/check", None),
]  # fmt: skip


def everything_in(folder):
    return {str(path): path.read_bytes() for path in folder.rglob("*") if path.is_file()}


@pytest.mark.parametrize("method, path, body", CHANGES)
def test_every_change_needs_the_session_token_and_the_right_origin(tmp_path, web, method, path, body):
    api = api_for(tmp_path, web, "localhost", "myapp.example")
    folder = tmp_path / "scans" / "20260101-000000-abcdef"
    folder.mkdir(parents=True)
    (folder / "result.json").write_text("{}", "utf-8")
    before = everything_in(tmp_path)
    assert send(api, method, path, body, token=False).status_code == 403
    for name, value in (("Origin", "https://evil.test"), ("Sec-Fetch-Site", "cross-site"), ("Host", "evil.test")):
        headers = {TOKEN_HEADER: api.guard.token, name: value}
        assert api.request(method, path, json=body, headers=headers).status_code == 403
    assert everything_in(tmp_path) == before


def test_that_list_of_changes_is_complete(api):
    routes = {
        (method, route.path) for route in api.guard.app.routes for method in getattr(route, "methods", None) or () if method not in ("GET", "HEAD")
    }
    assert len(routes) == len(CHANGES)


def test_a_site_is_added_as_not_proven_and_cannot_be_scanned_yet(api, tmp_path):
    before = (tmp_path / "scope.toml").read_text("utf-8")
    assert start(api, "my-new-app.example").json()["reason"] == "not_in_scope"
    reply = send(api, "POST", "/api/sites", {"address": "my-new-app.example"})
    assert reply.status_code == 201 and reply.json()["proven"] is False
    token = json.loads((tmp_path / "tokens.json").read_text("utf-8"))["my-new-app.example"]
    assert set(reply.json()) == {"host", "name", "url", "local", "proven", "dns"}
    assert reply.json()["dns"] == {"type": "TXT", "name": "_wapt.my-new-app.example", "value": ownership.proof_text(token)}
    assert (tmp_path / "scope.toml").read_text("utf-8").startswith(before.rstrip())
    assert start(api, "https://my-new-app.example/").json()["reason"] == "not_proven"
    assert send(api, "POST", "/api/sites", {"address": "https://my-new-app.example/x"}).json()["dns"] == reply.json()["dns"]
    assert api.get("/api/sites/my-new-app.example/proof").json() == reply.json()
    assert send(api, "DELETE", "/api/sites/my-new-app.example").status_code == 200
    assert (tmp_path / "scope.toml").read_text("utf-8").rstrip() == before.rstrip()


@pytest.mark.parametrize(
    "address, word",
    [
        ("http://192.168.1.10/", "private"), ("10.0.0.5:3000", "private"), ("http://169.254.169.254/", "private"), ("http://[fd00::1]/", "private"),
        ("http://router/", "private"), ("https://127.0.0.1/", "localhost"), ("http://localhost:3000", "this computer"), ("file:///etc/passwd", "http"),
        ('https://a.example"\n[[sites]]\nhost="b.example/', ""), ("https://*.example.com/", ""), ("https://user@a.example/", ""), ("", ""),
    ],
)  # fmt: skip
def test_sites_that_cannot_be_added(api, tmp_path, address, word):
    before = (tmp_path / "scope.toml").read_text("utf-8")
    reply = send(api, "POST", "/api/sites", {"address": address})
    assert reply.status_code in (400, 403, 422) and word in reply.text
    assert (tmp_path / "scope.toml").read_text("utf-8") == before and not (tmp_path / "tokens.json").exists()


def test_a_site_added_by_hand_is_never_removed(tmp_path, web):
    api = api_for(tmp_path, web, "localhost", "myapp.example")
    before = (tmp_path / "scope.toml").read_text("utf-8")
    assert "by hand" in send(api, "DELETE", "/api/sites/myapp.example").json()["detail"]
    assert send(api, "DELETE", "/api/sites/other.example").status_code == 403
    assert (tmp_path / "scope.toml").read_text("utf-8") == before


def test_check_again_remembers_what_it_finds(tmp_path, web, monkeypatch):
    api = api_for(tmp_path, web, "localhost", "myapp.example")

    def look(host, settings):
        ownership.remember_proof(settings.token_file, host, "dns")
        return ownership.VerifiedToken("dns", "a" * 48)

    monkeypatch.setattr("wapt.api.jobs.check_ownership", look)
    assert send(api, "POST", "/api/sites/myapp.example/check").json() == {"proven": True, "how": "dns", "token": "a" * 48}
    assert [site["proven"] for site in api.get("/api/scope").json()["sites"]] == [True, True]
    assert send(api, "POST", "/api/sites/other.example/check").status_code == 404


# -- settings ------------------------------------------------------------------------------


def test_settings_are_saved_and_the_engine_follows_them(tmp_path, web, monkeypatch):
    app = create_app(settings_for(tmp_path), 8787, web)
    api = TestClient(app, base_url=BASE)
    api.guard = app
    settings = api.get("/api/settings").json()
    assert settings["usual_scan"] == "standard" and settings["requests_per_second"] == 5
    assert [(k["max_pages"], k["max_requests"]) for k in settings["kinds"]] == [(1, 20), (10, 200), (25, 500)]
    changed = send(api, "PUT", "/api/settings", {"usual_scan": "deep", "requests_per_second": 9}).json()
    assert changed["usual_scan"] == "deep" and changed["requests_per_second"] == 9
    seen = []
    monkeypatch.setattr("wapt.engine.SafeClient", lambda scope, *a, **k: seen.append(scope.limits) or pytest.skip.Exception)
    with contextlib.suppress(Exception):
        run_scan("http://localhost:1/", settings_for(tmp_path))
    assert seen[0].requests_per_second == 9
    for wrong in ({"requests_per_second": 11}, {"requests_per_second": 0}, {"usual_scan": "attack"}):
        assert send(api, "PUT", "/api/settings", wrong).status_code == 400
    assert api.get("/api/settings").json() == changed


def test_lower_limits_in_the_scope_file_win(tmp_path, web):
    app = create_app(settings_for(tmp_path, extra="[limits]\nrequests_per_second = 2\nmax_pages = 5\nmax_requests = 50\n"), 8787, web)
    api = TestClient(app, base_url=BASE)
    api.guard = app
    settings = send(api, "PUT", "/api/settings", {"requests_per_second": 8}).json()
    assert settings["requests_per_second"] == 8 and settings["scope_speed"] == 2
    assert [(k["max_pages"], k["max_requests"], k["lowered"]) for k in settings["kinds"]] == [(1, 20, False), (5, 50, True), (5, 50, True)]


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
    assert f"/reports/{scan_id}/report.html" in api.get("/plain").text
    assert result["scan"]["kind"] == "standard"


def test_each_check_reports_its_own_progress(api):
    with serve({"/": (200, HTML, "<html>")}) as site:
        scan_id = run(api, site.url)
    job = api.get(f"/api/scans/{scan_id}/progress").json()
    result = api.get(f"/api/scans/{scan_id}").json()
    assert {c["id"]: c["result"]["status"] for c in job["checks"]} == {c["id"]: c["status"] for c in result["checks"]}
    assert all(c["state"] == "done" for c in job["checks"])
    assert sum(sum(c["result"]["by_severity"].values()) for c in job["checks"]) == result["summary"]["total"]


def test_starting_a_light_scan(api):
    with serve({"/": (200, HTML, '<html><a href="/two">')}) as site:
        reply = api.post("/api/scans", json={"address": site.url, "kind": "light"}, headers={TOKEN_HEADER: api.guard.token})
        api.jobs.wait()
    assert [c["id"] for c in reply.json()["checks"]] == ["headers", "cookies", "https"] and "/two" not in site.paths
    assert api.get(f"/api/scans/{reply.json()['id']}").json()["scan"]["kind"] == "light"
    assert api.post("/api/scans", json={"address": site.url, "kind": "attack"}, headers={TOKEN_HEADER: api.guard.token}).status_code == 400


# -- deleting ------------------------------------------------------------------------------


def test_delete_undo_and_delete_for_good(api, site, tmp_path, monkeypatch):
    scan_id = run(api, site)
    scans = tmp_path / "scans"
    before = everything_in(scans)
    assert send(api, "DELETE", f"/api/scans/{scan_id}").status_code == 200
    assert api.get("/api/scans").json()["scans"] == [] and api.get(f"/reports/{scan_id}/report.html").status_code == 404
    assert scan_id not in api.get("/plain").text and scan_id not in (scans / "index.html").read_text("utf-8")
    assert send(api, "POST", f"/api/scans/{scan_id}/restore").status_code == 200
    assert everything_in(scans) == before
    monkeypatch.setattr("wapt.api.app.UNDO_SECONDS", 0.05)
    send(api, "DELETE", f"/api/scans/{scan_id}")
    for _ in range(100):
        if not (scans / ".deleted").exists():
            break
        time.sleep(0.02)
    assert not (scans / ".deleted").exists() and not (scans / scan_id).exists()
    assert send(api, "POST", f"/api/scans/{scan_id}/restore").status_code == 400
    assert send(api, "DELETE", f"/api/scans/{scan_id}").status_code == 404


@pytest.mark.parametrize("scan_id", ["..", "%2e%2e", "..%2fscope.toml", ".", "index.html", "20260101-000000-abcdef", "20260101-000000-abcdef%2f..%2f.."])
def test_deleting_never_leaves_the_scans_folder(api, site, tmp_path, scan_id):
    run(api, site)
    before = everything_in(tmp_path)
    assert send(api, "DELETE", f"/api/scans/{scan_id}").status_code in (404, 405)
    assert everything_in(tmp_path) == before


# -- what changed --------------------------------------------------------------------------


def test_changes_since_the_scan_before(api, site):
    first = run(api, site)
    assert api.get(f"/api/scans/{first}/changes").json() == {"comparison": None, "why": None}
    second = run(api, site)
    assert api.get(f"/api/scans/{second}/changes").json()["comparison"]["summary"]["still_there"]
    assert api.get(f"/api/scans/{first}/changes").json()["comparison"] is None  # never compares with a newer one


def test_scan_again_is_only_offered_for_sites_in_the_scope_file(api, site, tmp_path):
    run(api, site)
    item = api.get("/api/scans").json()["scans"][0]
    assert item["can_scan_again"] is True and item["site"].startswith("localhost:")
    settings_for(tmp_path, "other.example")
    assert api.get("/api/scans").json()["scans"][0]["can_scan_again"] is False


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
    assert main(["--scope", "missing.toml", "serve"]) == 2 and "No scope file" in capsys.readouterr().err


# -- comparing -----------------------------------------------------------------------------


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


def test_checks_pages_to_skip_and_outside_lookups_are_saved_and_followed(tmp_path, web):
    api = api_for(tmp_path, web, "localhost")
    before = api.get("/api/settings").json()
    assert all(check["on"] and check["text"] for check in before["checks"] if check["id"] not in ("database", "ports"))
    assert before["outside_lookups"] is False and before["skip_pages"] == []
    send(api, "PUT", "/api/settings", {"checks": {"cors": False}})
    send(api, "PUT", "/api/settings", {"checks": {"files": False}, "skip_pages": ["https://myapp.example/admin/*", "admin/"]})
    after = send(api, "PUT", "/api/settings", {"outside_lookups": True}).json()
    assert {check["id"] for check in after["checks"] if not check["on"]} >= {"cors", "files"}
    assert after["skip_pages"] == ["/admin"] and after["outside_lookups"] is True
    for wrong in ({"checks": {"nothing": True}}, {"skip_pages": ["/"]}, {"skip_pages": ["/a b"]}):
        assert send(api, "PUT", "/api/settings", wrong).status_code == 400
    assert api.get("/api/settings").json() == after

    with serve({"/": (200, HTML, "<html>")}) as site:
        job = send(api, "POST", "/api/scans", {"address": site.url}).json()
        api.jobs.wait()
    result = api.get(f"/api/scans/{job['id']}").json()
    ran = [check["id"] for check in result["checks"]]
    assert ran == [check["id"] for check in job["checks"]] and not {"cors", "files"} & set(ran)
    assert result["scan"]["turned_off"] == ["Exposed files", "Access from other websites (CORS)"]


def test_a_scan_with_every_check_off_is_refused(tmp_path, web):
    api = api_for(tmp_path, web, "localhost")
    send(api, "PUT", "/api/settings", {"checks": dict.fromkeys(("headers", "cookies", "https"), False)})
    refused = send(api, "POST", "/api/scans", {"address": "http://localhost:1", "kind": "light"})
    assert refused.status_code == 400 and "turned off" in refused.json()["detail"]
