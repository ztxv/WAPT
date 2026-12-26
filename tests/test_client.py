"""The safety rules about network traffic."""

import gzip

import pytest
from helpers import HTML, client_for, pretend_remote, serve

from wapt.client import USER_AGENT
from wapt.errors import FetchError, OwnershipError, RequestLimitError, ScopeError
from wapt.ownership import create_token, proof_text, remember_proof
from wapt.urls import parse_url

OK = (200, HTML, "<p>hello</p>")


def redirect(to):
    return (302, [("Location", to)], "")


# -- scope ---------------------------------------------------------------------------------


def test_a_host_outside_the_scope_is_refused_before_anything_is_sent(tmp_path):
    client = client_for(tmp_path, "http://evil.test/", resolve=pytest.fail, connect=pytest.fail)
    with pytest.raises(ScopeError, match="not in the scope file"):
        client.fetch(client.target)
    assert client.requests_sent == 0


@pytest.mark.parametrize("to", ["http://evil.test/", "//evil.test/", "https://evil.test/x", "file:///etc/passwd"])
def test_redirects_out_of_scope_are_not_followed(tmp_path, to):
    with serve({"/": redirect(to)}) as site:
        client = client_for(tmp_path, site.url)
        with pytest.raises(ScopeError):
            client.fetch(client.target)
    assert site.paths == ["/"] and client.requests_sent == 1


def test_a_redirect_to_another_local_app_is_not_followed(tmp_path):
    with serve({"/": OK}) as other, serve({"/": redirect(other.url)}) as site:
        client = client_for(tmp_path, site.url)
        with pytest.raises(ScopeError, match="different app"):
            client.fetch(client.target)
    assert other.requests == []


def test_redirects_inside_the_site_are_followed_and_remembered(tmp_path):
    with serve({"/": redirect("/home"), "/home": OK}) as site:
        client = client_for(tmp_path, site.url)
        reply = client.fetch(client.target)
    assert reply.url.path == "/home" and [r.status for r in reply.history] == [302]


def test_redirect_loops_end(tmp_path):
    with serve({"/": redirect("/")}) as site:
        client = client_for(tmp_path, site.url)
        with pytest.raises(FetchError, match="too many times"):
            client.fetch(client.target)
    assert len(site.requests) == 6


# -- ownership -----------------------------------------------------------------------------


def remote(tmp_path, port, **options):
    options = {**pretend_remote(port), "txt_lookup": lambda name: [], **options}
    return client_for(tmp_path, "http://myapp.example/", "myapp.example", **options)


def test_a_remote_host_without_a_token_gets_no_requests_at_all(tmp_path):
    with serve({"/": OK}) as site:
        client = remote(tmp_path, site.port)
        with pytest.raises(OwnershipError, match="wapt token myapp.example"):
            client.fetch(client.target)
    assert site.requests == []


@pytest.mark.parametrize("records", [[], [proof_text("0" * 48)]])
def test_missing_or_wrong_dns_proof_sends_no_http(tmp_path, records):
    create_token("myapp.example", tmp_path / "tokens.json")
    client = remote(tmp_path, 1, txt_lookup=lambda _: records, resolve=pytest.fail, connect=pytest.fail)
    with pytest.raises(OwnershipError, match="_wapt.myapp.example"):
        client.fetch(client.target)
    assert client.requests_sent == 0


def test_the_dns_record_unlocks_the_host(tmp_path):
    token = create_token("myapp.example", tmp_path / "tokens.json")
    asked = []

    def lookup(name):
        asked.append(name)
        return ["v=spf1 -all", proof_text(token)]

    with serve({"/": OK}) as site:
        client = remote(tmp_path, site.port, txt_lookup=lookup)
        client.fetch(client.target)
        client.fetch(client.target)
    assert asked == ["_wapt.myapp.example"] and site.paths == ["/", "/"]


@pytest.mark.parametrize("how", ["dns", "file"])
def test_a_site_verified_before_is_scanned_without_looking_in_dns(tmp_path, how):
    remember_proof(tmp_path / "tokens.json", "myapp.example", how)
    with serve({"/": OK}) as site:
        client = remote(tmp_path, site.port, txt_lookup=pytest.fail)
        client.fetch(client.target)
    assert site.paths == ["/"]


@pytest.mark.parametrize("saved", ['{"other.example": {"how": "dns"}}', '{"myapp.example": true}', "[]", "not json"])
def test_a_saved_proof_for_another_site_or_a_damaged_list_unlocks_nothing(tmp_path, saved):
    create_token("myapp.example", tmp_path / "tokens.json")
    (tmp_path / "proofs.json").write_text(saved, "utf-8")
    client = remote(tmp_path, 1, resolve=pytest.fail, connect=pytest.fail)
    with pytest.raises(OwnershipError, match="_wapt.myapp.example"):
        client.fetch(client.target)
    assert client.requests_sent == 0


def test_a_redirect_to_a_second_host_needs_its_own_token(tmp_path):
    token = create_token("myapp.example", tmp_path / "tokens.json")
    routes = {"/": redirect("http://other.example/")}
    with serve(routes) as site:
        options = {**pretend_remote(site.port), "txt_lookup": lambda name: [proof_text(token)]}
        client = client_for(tmp_path, "http://myapp.example/", "myapp.example", "other.example", **options)
        with pytest.raises(OwnershipError, match="other.example"):
            client.fetch(client.target)


@pytest.mark.parametrize("address", ["127.0.0.1", "10.1.2.3", "192.168.1.1", "169.254.169.254", "::1", "::ffff:127.0.0.1"])
def test_a_remote_name_may_not_point_inside_this_network(tmp_path, address):
    token = create_token("myapp.example", tmp_path / "tokens.json")
    client = remote(tmp_path, 1, resolve=lambda host, port: [address], connect=pytest.fail, txt_lookup=lambda _: [proof_text(token)])
    with pytest.raises(ScopeError, match="private network"):
        client.fetch(client.target)


def test_localhost_must_really_be_this_computer(tmp_path):
    client = client_for(tmp_path, "http://localhost/", resolve=lambda h, p: ["93.184.215.14"], connect=pytest.fail)
    with pytest.raises(ScopeError, match="should be this computer"):
        client.fetch(client.target)


def test_the_address_is_looked_up_once_so_dns_cannot_switch_it(tmp_path):
    lookups = []

    def resolve(host, port):
        lookups.append(host)
        return ["127.0.0.1"]

    with serve({"/": OK}) as site:
        client = client_for(tmp_path, site.url, resolve=resolve)
        client.fetch(client.target)
        client.fetch(client.target)
    assert lookups == ["localhost"]


# -- gentle by default ---------------------------------------------------------------------


@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE", "TRACE"])
def test_only_read_only_methods_can_be_sent(tmp_path, method):
    client = client_for(tmp_path, "http://localhost/", connect=pytest.fail)
    with pytest.raises(ScopeError, match="read-only"):
        client.fetch(client.target, method=method)


@pytest.mark.parametrize("name", ["Cookie", "Authorization", "X-Forwarded-For", "User-Agent"])
def test_login_and_disguise_headers_cannot_be_sent(tmp_path, name):
    client = client_for(tmp_path, "http://localhost/", connect=pytest.fail)
    with pytest.raises(ScopeError, match="custom headers"):
        client.fetch(client.target, headers={name: "x"})


def test_the_user_agent_names_the_tool_and_no_cookies_are_kept(tmp_path):
    with serve({"/": (200, [*HTML, ("Set-Cookie", "a=b")], "")}) as site:
        client = client_for(tmp_path, site.url)
        client.fetch(client.target)
        client.fetch(client.target)
    assert all(headers["User-Agent"] == USER_AGENT and "Cookie" not in headers for _, _, headers in site.requests)
    assert USER_AGENT.startswith("WAPT/")


def test_requests_are_spaced_out(tmp_path):
    now, waits = [0.0], []

    def sleep(seconds):
        waits.append(round(seconds, 3))
        now[0] += seconds

    with serve({"/": OK}) as site:
        client = client_for(tmp_path, site.url, clock=lambda: now[0], sleep=sleep)
        for _ in range(4):
            client.fetch(client.target)
    assert waits == [0.2, 0.2, 0.2]  # 5 a second


def test_the_total_number_of_requests_is_capped(tmp_path):
    with serve({"/": OK}) as site:
        client = client_for(tmp_path, site.url, extra="[limits]\nmax_requests = 3\n")
        for _ in range(3):
            client.fetch(client.target)
        with pytest.raises(RequestLimitError):
            client.fetch(client.target)
    assert len(site.requests) == 3


def test_slow_sites_time_out(tmp_path):
    import time

    with serve({"/": lambda headers: time.sleep(0.6) or OK}) as site:
        client = client_for(tmp_path, site.url, extra="[limits]\ntimeout_seconds = 0.2\n")
        with pytest.raises(FetchError) as caught:
            client.fetch(client.target)
    assert caught.value.kind == "timeout"


# -- reading answers -----------------------------------------------------------------------


def test_large_answers_are_cut_short(tmp_path):
    with serve({"/": (200, [], b"x" * 500_000)}) as site:
        client = client_for(tmp_path, site.url)
        reply = client.fetch(client.target, max_bytes=1000)
    assert len(reply.body) == 1000 and reply.cut_short


def test_a_gzip_bomb_does_not_fill_memory(tmp_path):
    bomb = gzip.compress(b"\0" * 50_000_000)
    with serve({"/": (200, [("Content-Encoding", "gzip")], bomb)}) as site:
        client = client_for(tmp_path, site.url)
        reply = client.fetch(client.target, max_bytes=10_000)
    assert len(reply.body) == 10_000 and reply.cut_short


def test_nothing_listening_is_a_clear_error(tmp_path):
    with serve({}) as site:
        pass
    client = client_for(tmp_path, site.url)
    with pytest.raises(FetchError, match="Nothing is answering") as caught:
        client.fetch(client.target)
    assert caught.value.kind == "refused"


def test_only_one_module_opens_connections():
    """If this fails, something has found a way around the safety rules.

    outside.py never contacts a scanned site. test_siteinfo.py holds it to three public services.
    """
    from pathlib import Path

    import wapt

    banned = ["http.client", "urllib.request", "import requests", "import httpx", "create_connection", ".connect("]
    for path in Path(wapt.__file__).parent.rglob("*.py"):
        if path.name in ("client.py", "outside.py") or "demo" in path.parts:
            continue
        text = path.read_text("utf-8")
        # The API needs a socket to listen on. It still may not connect to anything.
        for word in banned + ([] if path.parent.name == "api" else ["import socket"]):
            assert word not in text, f"{path.name} uses {word}"


def test_the_engine_does_not_need_the_api_or_the_demo():
    import subprocess
    import sys

    code = "import sys, wapt.cli, wapt.engine; print([m for m in ('fastapi', 'uvicorn', 'cryptography') if m in sys.modules])"
    assert subprocess.run([sys.executable, "-c", code], capture_output=True, text=True).stdout.strip() == "[]"


def test_urls_cannot_smuggle_headers():
    with pytest.raises(ScopeError):
        parse_url("http://localhost/").join("/a\r\nHost: evil.test")
