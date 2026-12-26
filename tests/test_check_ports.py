"""The open ports check, against pretend services. What matters most: no false alarms, and nothing said that isn't on the list."""

import json
import socket
import threading
from contextlib import contextmanager

import pytest
from helpers import FAST, HTML, check, client_for, rule_ids, serve, settings_for

from wapt import ports
from wapt.checks import all_checks
from wapt.engine import check_again, run_scan
from wapt.errors import OwnershipError, ScopeError
from wapt.hosting import find_host
from wapt.preferences import Preferences
from wapt.siteinfo import Lookups
from wapt.urls import parse_url

ONLY = Preferences(checks={c.id: c.id == "ports" for c in all_checks()})
SITE = {"/": (200, HTML, "<h1>Hi</h1>")}
HOST = "shop.example"


def says(first):
    """A service that speaks as soon as somebody connects."""
    return lambda message: (first, b"")


def answers(replies, first=b""):
    """A service that waits to be asked. `replies` maps the start of a message to an answer."""
    return lambda message: (first, next((reply for start, reply in replies.items() if message.startswith(start)), b""))


def web(status="200 OK", body="hello", headers=""):
    return f"HTTP/1.1 {status}\r\n{headers}\r\n{body}".encode()


def mongo(text):
    return (len(text) + 16).to_bytes(4, "little") + bytes(8) + (2013).to_bytes(4, "little") + bytes(5) + text


HANDSHAKE = b"\x0a8.4.3\0" + bytes(40)
MYSQL = len(HANDSHAKE).to_bytes(3, "little") + b"\0" + HANDSHAKE


class Server:
    """A pretend server. Port 80 is the website, `services` are the other open ports, and `heard` is everything said to them."""

    def __init__(self, web_port, services):
        self.web_port, self.services, self.tried, self.heard = web_port, services, [], []
        self.stops_after = None  # how many connections it takes before it blocks the visitor

    def connect(self, address, port, timeout):
        self.tried.append(port)
        if self.stops_after is not None and len(self.tried) > self.stops_after:
            raise TimeoutError
        if port == 80:
            return socket.create_connection(("127.0.0.1", self.web_port), timeout)
        if port not in self.services:
            raise ConnectionRefusedError
        ours, theirs = socket.socketpair()
        threading.Thread(target=self._talk, args=(theirs, self.services[port], port), daemon=True).start()
        return ours

    def _talk(self, sock, service, port):
        with sock:
            sock.settimeout(0.15)
            try:
                if first := service(b"")[0]:
                    sock.sendall(first)
                message = sock.recv(4096)
                self.heard.append((port, message))
                sock.sendall(service(message)[1])
            except OSError:
                pass


@contextmanager
def server(services):
    with serve(SITE) as site:
        yield Server(site.port, services)


def look(tmp_path, pretend, kind="standard", dns=None, preferences=ONLY, **options):
    settings = settings_for(tmp_path, HOST)
    from wapt import ownership

    ownership.create_token(HOST, settings.token_file)
    ownership.remember_proof(settings.token_file, HOST, "dns")
    client = {**FAST, "resolve": lambda host, port: ["93.184.215.14"], "connect": pretend.connect}
    lookups = Lookups(lambda name, kind: (dns or {}).get(kind, []), lambda url: None)
    return run_scan(f"http://{HOST}/", settings, kind=kind, preferences=preferences, client_options=client, lookups=lookups, **options).result


def found(result):
    """Rule, severity and place of everything but the list of web ports."""
    return {(f["rule_id"], f["severity"], tuple(f["places"])) for f in result["findings"] if f["rule_id"] != "PORTS-008"}


OPEN_DATABASES = {
    6379: answers({b"PING": b"+PONG\r\n"}),
    11211: answers({b"version": b"VERSION 1.6.21\r\n"}),
    27017: answers({ports.MONGO: mongo(b"\x04databases\0secret_db_name\x01ok\0")}),
    5432: answers({ports.POSTGRES: b"R" + (8).to_bytes(4, "big") + bytes(4)}),
    9200: answers({b"GET / ": web(body='{"cluster_name":"x","version":{}}')}),
    5984: answers({b"GET / ": web(body='{"couchdb":"Welcome"}'), b"GET /_all": web(body='["secret_db_name"]')}),
}
LOCKED_DATABASES = {
    6379: answers({b"PING": b"-NOAUTH Authentication required.\r\n"}),
    27017: answers({ports.MONGO: mongo(b"command listDatabases requires authentication")}),
    5432: answers({ports.POSTGRES: b"R" + (23).to_bytes(4, "big") + (10).to_bytes(4, "big") + b"SCRAM-SHA-256\0"}),
    3306: says(MYSQL),
    1433: answers({ports.SQL_SERVER: b"\x04\x01" + bytes(40)}),
    9200: answers({b"GET / ": web("401 Unauthorized", '{"error":{"type":"security_exception"}}')}),
    5984: answers({b"GET / ": web(body='{"couchdb":"Welcome"}'), b"GET /_all": web("401 Unauthorized", "{}")}),
}


@pytest.mark.parametrize("services, rule, severity", [(OPEN_DATABASES, "PORTS-001", "critical"), (LOCKED_DATABASES, "PORTS-003", "medium")])
def test_a_database_is_critical_only_if_it_lets_a_stranger_in(tmp_path, services, rule, severity):
    with server(services) as pretend:
        result = look(tmp_path, pretend)
    assert found(result) == {(rule, severity, (f"port {port}",)) for port in services}
    assert "secret_db_name" not in json.dumps(result)


def test_ways_to_control_the_server(tmp_path):
    services = {
        2375: answers({b"GET / ": web("404 Not Found", "{}"), b"GET /version": web(body='{"ApiVersion":"1.47"}')}),
        5900: answers({ports.VNC: b"\x01\x01"}, first=b"RFB 003.008\n"),
        5901: answers({ports.VNC: b"\x01\x02"}, first=b"RFB 003.008\n"),
        3389: answers({ports.REMOTE_DESKTOP: bytes.fromhex("030000130ed000001234000209080002000000")}),
        23: says(b"\xff\xfd\x18\xff\xfd\x20"),
        22: says(b"SSH-2.0-OpenSSH_9.6\r\n"),
        21: says(b"220 (vsFTPd 3.0.5)\r\n"),
    }
    with server(services) as pretend:
        result = look(tmp_path, pretend)
    assert found(result) == {
        ("PORTS-002", "critical", ("port 2375",)), ("PORTS-002", "critical", ("port 5900",)), ("PORTS-004", "medium", ("port 5901",)),
        ("PORTS-004", "medium", ("port 3389",)), ("PORTS-004", "medium", ("port 23",)), ("PORTS-005", "low", ("port 22",)),
        ("PORTS-005", "low", ("port 21",)),
    }  # fmt: skip


def test_a_port_number_alone_proves_nothing(tmp_path):
    """Things that aren't databases, on database ports. None may be called one."""
    services = {
        6379: says(b"\x00\x01\x02"), 27017: answers({b"": b"HTTP/1.0 200 OK\r\n\r\nnot mongo"}), 5432: answers({}), 3306: says(b"go away\n"),
        9200: answers({b"GET": web("401 Unauthorized", "log in")}), 8080: answers({b"GET": web(headers="Server: nginx\r\n")}), 25: says(b"220 mx ESMTP Postfix\r\n"),
        3389: answers({ports.REMOTE_DESKTOP: b"HTTP/1.1 400 Bad Request\r\n\r\n"}),
    }  # fmt: skip
    with server(services) as pretend:
        result = look(tmp_path, pretend)
    assert found(result) == {
        ("PORTS-006", "info", ("port 25", "port 8080", "port 9200")),
        ("PORTS-007", "info", ("port 27017", "port 3306", "port 3389", "port 5432", "port 6379")),
    }
    unknown = next(f for f in result["findings"] if f["rule_id"] == "PORTS-007")
    assert unknown["confidence"] == "low" and "5432: often PostgreSQL database" in unknown["evidence"][0]["value"]


def test_protected_services_that_turn_strangers_away_are_only_information(tmp_path):
    refused = b"\xff\x6a\x04Host '1.2.3.4' is not allowed to connect to this MySQL server"
    services = {6379: says(b"-DENIED Redis is running in protected mode because protected mode is enabled\r\n"), 3306: says(len(refused).to_bytes(3, "little") + b"\0" + refused)}
    with server(services) as pretend:
        assert found(look(tmp_path, pretend)) == {("PORTS-006", "info", ("port 3306", "port 6379"))}


def test_only_web_ports_open(tmp_path):
    with server({443: answers({})}) as pretend:
        result = look(tmp_path, pretend)
    assert rule_ids(result) == {"PORTS-008"} and result["findings"][0]["severity"] == "info"
    assert pretend.heard == [] or all(port == 443 and message == b"" for port, message in pretend.heard)


@pytest.mark.parametrize("kind, number", [("light", 22), ("standard", 100), ("deep", 1000)])
def test_each_kind_tries_its_own_number_of_ports(tmp_path, kind, number):
    with server({}) as pretend:
        result = look(tmp_path, pretend, kind)
    assert len(set(pretend.tried)) == number == len(check(result, "ports")["looked_at"])
    assert set(ports.RISKY) <= set(ports.USUAL) and len(ports.RISKY) == 20


def test_a_firewall_that_answers_for_every_port_is_not_judged(tmp_path):
    with server(dict.fromkeys(ports.USUAL, answers({}))) as pretend:
        result = look(tmp_path, pretend)
    assert result["findings"] == [] and "usually a firewall" in check(result, "ports")["gaps"][0]
    assert check(result, "ports")["status"] == "nothing_to_check"


def test_a_server_that_blocks_the_scan_is_never_a_pass(tmp_path):
    with server({}) as pretend:
        pretend.stops_after = 60
        said = check(look(tmp_path, pretend), "ports")
    assert said["status"] == "could_not_check" and "stopped answering" in said["problems"][0]


@pytest.mark.parametrize("dns", [{"CNAME": ["cname.vercel-dns.com"]}, {"PTR": ["box123.bluehost.com"]}])
def test_shared_servers_are_left_alone(tmp_path, dns):
    with server(OPEN_DATABASES) as pretend:
        said = check(look(tmp_path, pretend, dns=dns), "ports")
    assert said["status"] == "not_applicable" and set(pretend.tried) == {80}


def test_a_rented_server_is_not_a_shared_one():
    names = ["static.1.2.3.4.clients.your-server.de"]
    from wapt.client import Response

    host = find_host(HOST, Response(parse_url(f"http://{HOST}/"), 200, ()), [], [], names)
    assert host.name == "Hetzner" and not host.shared


def test_nothing_is_tried_if_the_host_could_not_be_looked_up(tmp_path, monkeypatch):
    monkeypatch.setattr("wapt.siteinfo.describe", lambda *a, **k: 1 / 0)
    with server(OPEN_DATABASES) as pretend:
        assert check(look(tmp_path, pretend), "ports")["status"] == "could_not_check"
    assert set(pretend.tried) == {80}


def test_it_is_off_until_turned_on_and_never_tries_this_computer(tmp_path):
    with server(OPEN_DATABASES) as pretend:
        assert "ports" not in {c["id"] for c in look(tmp_path, pretend, preferences=Preferences())["checks"]}
        assert set(pretend.tried) <= {80, 443}
    with serve(SITE) as site:
        result = run_scan(site.url, settings_for(tmp_path), preferences=ONLY, client_options=FAST).result
    assert check(result, "ports")["status"] == "not_applicable"


def test_checking_again_after_closing_the_port(tmp_path):
    with server({6379: OPEN_DATABASES[6379]}) as pretend:
        result = look(tmp_path, pretend)
        finding = next(f["id"] for f in result["findings"] if f["rule_id"] == "PORTS-001")
        options = {
            "client_options": {**FAST, "resolve": lambda host, port: ["93.184.215.14"], "connect": pretend.connect},
            "lookups": Lookups(lambda name, kind: [], lambda url: None),
        }
        settings = settings_for(tmp_path, HOST)
        assert check_again(result, finding, settings, **options)["state"] == "still_there"
        pretend.services[6379] = LOCKED_DATABASES[6379]
        locked = check_again(result, finding, settings, **options)
        assert locked["state"] == "fixed" and locked["also"] == ["Your database can be reached from the internet: port 6379"]
        del pretend.services[6379]
        assert check_again(result, finding, settings, **options) == {"state": "fixed", "why": None, "also": []}


# -- the rule that keeps it harmless ---------------------------------------------------------------


def test_only_listed_ports_and_greetings_are_allowed(tmp_path):
    options = {"resolve": lambda host, port: ["93.184.215.14"], "connect": pytest.fail, "txt_lookup": lambda name: []}
    site = parse_url("https://shop.example/")
    ports.require_harmless(site, [6379], ports.REDIS)
    for numbers, message in (([6379], b"FLUSHALL\r\n"), ([6379], b"KEYS *\r\n"), ([40404], b""), ([80], b"GET /admin HTTP/1.0\r\n\r\n")):
        with pytest.raises(ScopeError):
            ports.require_harmless(site, numbers, message)
    with pytest.raises(OwnershipError):
        client_for(tmp_path, str(site), HOST, **options).open_ports((22,))
    with pytest.raises(ScopeError):
        client_for(tmp_path, str(site), "other.example", **options).greet_port(22, b"")
    with pytest.raises(ScopeError, match="this computer"):
        client_for(tmp_path, "http://localhost:3000/", "localhost", **options).open_ports((22,))
