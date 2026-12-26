"""What WAPT says about a site besides its problems. Every answer here is made up; nothing is looked up for real."""

import json
from pathlib import Path

import jsonschema
import pytest
from helpers import HTML, JS, pretend_remote, serve, settings_for

from wapt import outside, ownership
from wapt.client import Response
from wapt.engine import run_scan
from wapt.hosting import find_host
from wapt.preferences import Preferences
from wapt.report import render_report
from wapt.siteinfo import Lookups
from wapt.urls import parse_url

SCHEMA = json.loads((Path(__file__).parent.parent / "docs" / "results.schema.json").read_text("utf-8"))
RDAP = {
    "events": [{"eventAction": "registration", "eventDate": "2019-04-02T10:00:00Z"}, {"eventAction": "expiration", "eventDate": "2027-04-02T10:00:00Z"}],
    "entities": [{"roles": ["registrar"], "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "Example Registrar"]]]}],
}  # fmt: skip


def scan_remote(tmp_path, routes, host="shop.myapp.example", dns=None, answers=None, address="93.184.215.14", **chosen):
    """Scan a pretend remote site. Returns the result, the addresses outside services were asked, and the DNS questions."""
    settings, asked, questions = settings_for(tmp_path, host), [], []
    ownership.create_token(host, settings.token_file)
    ownership.remember_proof(settings.token_file, host, "dns")

    def look(name, kind):
        questions.append((name, kind))
        return (dns or {}).get((name, kind), [])

    def ask(url):
        asked.append(url)
        reply = next((reply for start, reply in (answers or {}).items() if url.startswith(start)), None)
        if isinstance(reply, Exception):
            raise reply
        return reply

    with serve(routes) as site:
        result = run_scan(
            f"http://{host}/", settings, kind="standard", preferences=Preferences(**chosen),
            client_options=pretend_remote(site.port, address), lookups=Lookups(look, ask),
        ).result  # fmt: skip
    jsonschema.validate(result, SCHEMA)
    return result, asked, questions


# -- who hosts it ----------------------------------------------------------------------------


def hosted(host="myapp.example", headers=(), addresses=("93.184.215.14",), cnames=(), names=()):
    return find_host(host, Response(parse_url(f"https://{host}/"), 200, tuple(headers)), list(addresses), list(cnames), list(names))


@pytest.mark.parametrize("clues, name, sure, shared", [
    ({"host": "my-app.vercel.app"}, "Vercel", True, True),
    ({"cnames": ["cname.vercel-dns.com."]}, "Vercel", True, True),
    ({"headers": [("X-Vercel-Id", "iad1::abc")]}, "Vercel", False, True),
    ({"headers": [("CF-RAY", "1"), ("X-Vercel-Id", "iad1::abc")], "addresses": ["104.16.1.1"]}, "Vercel", False, True),
    ({"headers": [("Server", "cloudflare")], "addresses": ["104.16.1.1"]}, "Cloudflare", True, True),
    ({"addresses": ["2606:4700::1"]}, "Cloudflare", True, True),
    ({"addresses": ["185.199.108.153"]}, "GitHub Pages", True, True),
    ({"names": ["ec2-1-2-3-4.compute-1.amazonaws.com."]}, "Amazon EC2", False, False),
])  # fmt: skip
def test_the_host_is_recognised_and_only_certain_with_proof(clues, name, sure, shared):
    host = hosted(**clues)
    assert (host.name, host.sure, host.shared) == (name, sure, shared) and host.why.endswith(".")


@pytest.mark.parametrize("clues", [
    {}, {"headers": [("Server", "nginx")]}, {"host": "notvercel.app"}, {"host": "vercel.app.evil.example"}, {"cnames": ["fakevercel-dns.com"]},
])  # fmt: skip
def test_no_clue_means_no_host(clues):
    assert hosted(**clues) is None


# -- what it's built with ----------------------------------------------------------------------


def test_tools_are_named_with_a_reason_and_guesses_are_marked(tmp_path):
    page = '<meta name="generator" content="WordPress 6.4.2"><link href="/wp-content/a.css"><script src="/a.js"></script>'
    routes = {
        "/": (200, [*HTML, ("X-Powered-By", "PHP/8.3.1"), ("Set-Cookie", "PHPSESSID=1")], page),
        "/a.js": (200, JS, 'throw Error("Minified React error #1")'),
    }
    with serve(routes) as site:
        result = run_scan(site.url, settings_for(tmp_path)).result
    found = {tool["name"]: tool["sure"] for tool in result["site_info"]["built_with"]}
    assert found == {"PHP/8.3.1": True, "WordPress 6.4.2": True, "React": False}  # each once, although WordPress and PHP left two clues
    report = render_report(result)
    assert "Probably React" in report and "WordPress 6.4.2" in report and "Probably WordPress" not in report
    jsonschema.validate(result, SCHEMA)


def test_text_about_a_tool_is_not_a_sign_of_it(tmp_path):
    text = "<p>We moved from WordPress to Next.js and React, away from wp-content. Shopify and Angular (ng-version) too.</p>"
    with serve({"/": (200, HTML, text)}) as site:
        assert run_scan(site.url, settings_for(tmp_path)).result["site_info"]["built_with"] == []


def test_what_a_site_says_about_itself_is_untrusted(tmp_path):
    with serve({"/": (200, [*HTML, ("X-Powered-By", "<script>alert(1)</script>")], "<html>")}) as site:
        result = run_scan(site.url, settings_for(tmp_path)).result
    assert "<script>alert" not in render_report(result) and "&lt;script&gt;alert" in render_report(result)


# -- DNS and outside services --------------------------------------------------------------------

DNS = {
    ("shop.myapp.example", "A"): ["93.184.215.14"], ("shop.myapp.example", "TXT"): ["v=spf1 -all"],
    ("shop.myapp.example", "ZONE"): ["myapp.example"], ("myapp.example", "NS"): ["ns1.dns.example"],
}  # fmt: skip
ANSWERS = {
    "https://rdap.org/domain/myapp.example": RDAP,
    "https://crt.sh/": [{"name_value": "*.myapp.example\nold.myapp.example"}, {"name_value": "shop.myapp.example"}, {"name_value": "evil.test"}, {}, 7],
    "https://internetdb.shodan.io/93.184.215.14": {"ports": [443, 22, "x", 99999], "vulns": ["CVE-1"]},
}


def test_a_site_on_this_computer_is_never_looked_up(tmp_path):
    def never(*question):
        raise AssertionError(question)

    with serve({"/": (200, HTML, "<html>")}) as site:
        result = run_scan(site.url, settings_for(tmp_path), preferences=Preferences(outside_lookups=True), lookups=Lookups(never, never)).result
    assert result["site_info"] == {"hosted_by": None, "built_with": [], "dns": [], "outside": None}


def test_outside_services_are_not_asked_unless_somebody_turned_them_on(tmp_path):
    result, asked, _ = scan_remote(tmp_path, {"/": (200, HTML, "<html>")}, dns=DNS, answers=ANSWERS)
    info = result["site_info"]
    assert asked == [] and info["outside"] is None
    assert [(r["type"], r["name"], r["value"]) for r in info["dns"]] == [
        ("A", "shop.myapp.example", "93.184.215.14"), ("TXT", "shop.myapp.example", "v=spf1 -all"), ("NS", "myapp.example", "ns1.dns.example"),
    ]  # fmt: skip


def test_outside_services_only_get_the_domain_and_the_address(tmp_path):
    result, asked, _ = scan_remote(tmp_path, {"/": (200, HTML, "<html>")}, dns=DNS, answers=ANSWERS, outside_lookups=True)
    assert result["site_info"]["outside"] == {
        "domain": {"name": "myapp.example", "registrar": "Example Registrar", "registered": "2019-04-02", "expires": "2027-04-02"},
        "subdomains": ["old.myapp.example"], "seen_ports": [22, 443], "notes": [],
    }  # fmt: skip
    assert asked == [
        "https://rdap.org/domain/myapp.example", "https://crt.sh/?q=%25.myapp.example&output=json", "https://internetdb.shodan.io/93.184.215.14",
    ]  # fmt: skip
    report = render_report(result)
    assert "Seen by Shodan" in report and "hasn&#x27;t confirmed" in report and "CVE-1" not in json.dumps(result)


def test_a_service_that_fails_costs_only_its_own_part(tmp_path):
    answers = {**ANSWERS, "https://crt.sh/": TimeoutError(), "https://rdap.org/": ["nonsense"]}
    result, _, _ = scan_remote(tmp_path, {"/": (200, HTML, "<html>")}, dns=DNS, answers={"https://rdap.org/": 3, **{k: v for k, v in answers.items() if "rdap" not in k}}, outside_lookups=True)
    found = result["site_info"]["outside"]
    assert found["domain"] is None and found["subdomains"] == [] and found["seen_ports"] == [22, 443]
    assert len(found["notes"]) == 1 and found["notes"][0].startswith("crt.sh") and result["scan"]["status"] == "complete"


def test_an_address_from_a_hosting_company_is_not_looked_up_as_if_it_were_yours(tmp_path):
    dns = {("my-app.vercel.app", "ZONE"): ["vercel.app"], ("vercel.app", "NS"): ["ns1.vercel-dns.com"]}
    result, asked, questions = scan_remote(tmp_path, {"/": (200, HTML, "<html>")}, host="my-app.vercel.app", dns=dns, answers=ANSWERS, outside_lookups=True)
    info = result["site_info"]
    assert asked == [] and ("vercel.app", "NS") not in questions and info["dns"] == []
    assert info["hosted_by"]["name"] == "Vercel" and len(info["outside"]["notes"]) == 2


@pytest.mark.parametrize("address", [
    "http://rdap.org/domain/a.example", "https://rdap.org.evil.test/", "https://evil.test/", "https://rdap.org@evil.test/", "https://rdap.org:8443/", "file:///etc/passwd",
])  # fmt: skip
def test_only_three_services_can_be_asked(address, monkeypatch):
    monkeypatch.undo()  # the real function, which has to refuse before it opens anything
    monkeypatch.setattr("urllib.request.OpenerDirector.open", lambda *a, **k: pytest.fail("a connection was opened"))
    with pytest.raises(ValueError, match="may ask"):
        outside.get_json(address)
    assert outside.SERVICES == {"rdap.org", "crt.sh", "internetdb.shodan.io"}


def test_only_the_registry_lookup_may_redirect_and_only_to_a_secure_address():
    import urllib.error
    import urllib.request

    def follow(start, to):
        return outside._HttpsOnly().redirect_request(urllib.request.Request(start), None, 302, "Found", {}, to)

    assert follow("https://rdap.org/domain/a.example", "https://rdap.registry.example/domain/a.example").host == "rdap.registry.example"
    for start, to in (("https://rdap.org/x", "http://rdap.registry.example/"), ("https://crt.sh/x", "https://elsewhere.example/")):
        with pytest.raises(urllib.error.URLError):
            follow(start, to)


def test_the_registered_domain_is_found_above_a_smaller_zone():
    asked = []

    def ask(url):
        asked.append(url.rsplit("/", 1)[1])
        return RDAP if url.endswith("/myapp.example") else None

    assert outside.registration("eu.myapp.example", ask)["name"] == "myapp.example" and asked == ["eu.myapp.example", "myapp.example"]
    asked.clear()
    assert outside.registration("nobody.example", ask) is None and asked == ["nobody.example"]  # never just "example"


def test_a_fault_in_this_extra_part_does_not_stop_a_scan(tmp_path, monkeypatch):
    monkeypatch.setattr("wapt.siteinfo.find_tools", lambda site: 1 / 0)
    with serve({"/": (200, HTML, "<html>")}) as site:
        result = run_scan(site.url, settings_for(tmp_path)).result
    assert result["scan"]["status"] == "complete" and "site_info" not in result
