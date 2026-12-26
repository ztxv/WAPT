"""Which doors besides the website are open on its server, and what is behind them?

An open port isn't a problem by itself, so nothing is judged by its number. WAPT says hello the way a normal program would,
and only a service that answers in its own language counts as confirmed. It never tries a password.
"""

from __future__ import annotations

import json
import re
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

from wapt import ports
from wapt.checks import Context
from wapt.errors import FetchError, ScopeError
from wapt.models import Outcome

MAX_ASKED = 40
OPEN, LOGIN, OTHER, UNKNOWN = "open", "login", "other", "unknown"
DATABASE, CONTROL, SHELL = "database", "control", "shell"


@dataclass(frozen=True)
class Service:
    """What answered on a port. `door` says if it let a stranger in, asked for a login, or can't be judged."""

    name: str
    door: str
    group: str = ""
    said: str = ""


NOBODY = Service("", UNKNOWN)


def _words(reply: bytes) -> str:
    """The first line of an answer, without anything that isn't plain text."""
    line = reply.split(b"\n")[0].decode("ascii", "ignore")
    return re.sub(r"[^\x20-\x7e]", "", line).strip()[:80]


def _speaks_first(reply: bytes) -> Service | None:
    """Services that introduce themselves as soon as somebody connects."""
    text = _words(reply)
    if reply.startswith(b"SSH-"):
        return Service("SSH remote login", LOGIN, SHELL, text)
    if reply.startswith(b"RFB 0"):
        return Service("VNC screen sharing", LOGIN, CONTROL, text)
    if reply.startswith(b"220") and re.search(r"(?i)smtp|mail|postfix|exim", text):
        return Service("email", OTHER)
    if reply.startswith(b"220") and re.search(r"(?i)ftp|filezilla", text):
        return Service("FTP file transfer", LOGIN, SHELL, text)
    if reply.startswith((b"+OK", b"* OK")):
        return Service("email", OTHER)
    if reply.startswith(b"-DENIED Redis"):  # it says this and hangs up, before anybody asks
        return Service("Redis database that only lets its own computer in", OTHER)
    if reply[:1] == b"\xff" and reply[1:2] in (b"\xfb", b"\xfc", b"\xfd", b"\xfe"):
        return Service("Telnet remote login", LOGIN, CONTROL)
    # MySQL: a length, a zero, then protocol 10 and its version. Or an error, if this visitor may not even try.
    if len(reply) > 6 and reply[3:4] == b"\0" and int.from_bytes(reply[:3], "little") == len(reply) - 4:
        if reply[4:5] == b"\x0a" and (version := re.match(rb"[\w.+~:-]{3,60}\0", reply[5:])):
            return Service("MySQL or MariaDB database", LOGIN, DATABASE, version.group()[:-1].decode())
        if reply[4:5] == b"\xff" and b"is not allowed to connect" in reply:
            return Service("MySQL or MariaDB database that only lets certain computers in", OTHER)
    return None


def _http(reply: bytes) -> tuple[int, str, dict] | None:
    """The status, the server's name and the JSON in an HTTP answer."""
    match = re.match(rb"HTTP/1\.[01] (\d{3})", reply)
    if not match:
        return None
    head, _, body = reply.partition(b"\r\n\r\n")
    server = re.search(rb"(?im)^server:\s*([^\r\n]{1,80})", head)
    try:
        data = json.loads(body)
    except ValueError:
        data = {}
    return int(match.group(1)), _words(server.group(1)) if server else "", data if isinstance(data, dict | list) else {}


class _Port:
    def __init__(self, context: Context, number: int):
        self.context, self.number = context, number

    def ask(self, message: bytes) -> bytes:
        return self.context.client.greet_port(self.number, message)

    def http(self, path: str) -> tuple[int, str, dict] | None:
        return _http(self.ask(ports.http_greeting(path, self.context.client.target.host)))

    def identify(self) -> Service:
        if first := self.ask(ports.LISTEN):
            service = _speaks_first(first) or Service("", UNKNOWN, said=_words(first))
            return self._vnc() or service if first.startswith(b"RFB 0") else service
        expected = {
            6379: self._redis, 11211: self._memcached, 27017: self._mongo, 27018: self._mongo, 5432: self._postgres, 5433: self._postgres,
            3389: self._remote_desktop, 1433: self._sql_server,
        }.get(self.number)  # fmt: skip
        return (expected() if expected else self._web()) or NOBODY

    def _vnc(self) -> Service | None:
        """After both versions, the server lists the kinds of login it takes. Kind 1 is none at all."""
        reply = self.ask(ports.VNC)
        kinds = reply[13 : 13 + reply[12]] if len(reply) > 12 and reply[:12] >= b"RFB 003.007\n" else b""
        return Service("VNC screen sharing", OPEN, CONTROL, _words(reply)) if 1 in kinds else None

    def _redis(self) -> Service | None:
        reply = self.ask(ports.REDIS)
        if reply.startswith(b"+PONG"):
            return Service("Redis database", OPEN, DATABASE, _words(reply))
        return Service("Redis database", LOGIN, DATABASE, _words(reply)) if reply.startswith(b"-NOAUTH") else None

    def _memcached(self) -> Service | None:
        reply = self.ask(ports.MEMCACHED)
        return Service("Memcached database", OPEN, DATABASE, _words(reply)) if re.match(rb"VERSION \d", reply) else None

    def _mongo(self) -> Service | None:
        reply = self.ask(ports.MONGO)
        if len(reply) < 21 or reply[12:16] != (2013).to_bytes(4, "little"):
            return None
        if b"\x04databases\0" in reply:  # the list itself, which a database with a login refuses to give
            return Service("MongoDB database", OPEN, DATABASE)
        return Service("MongoDB database", LOGIN, DATABASE) if b"requires authentication" in reply or b"Unauthorized" in reply else None

    def _postgres(self) -> Service | None:
        reply = self.ask(ports.POSTGRES)
        if reply[:1] == b"R" and len(reply) >= 9:
            return Service("PostgreSQL database", LOGIN if any(reply[5:9]) else OPEN, DATABASE)
        if reply[:1] == b"E" and b"SFATAL\0" in reply:
            return Service("PostgreSQL database", LOGIN, DATABASE)
        return None

    def _remote_desktop(self) -> Service | None:
        reply = self.ask(ports.REMOTE_DESKTOP)
        return Service("Windows Remote Desktop", LOGIN, CONTROL) if reply[:2] == b"\x03\0" and reply[5:6] == b"\xd0" else None

    def _sql_server(self) -> Service | None:
        reply = self.ask(ports.SQL_SERVER)
        return Service("Microsoft SQL Server database", LOGIN, DATABASE) if reply[:2] == b"\x04\x01" and len(reply) > 20 else None

    def _web(self) -> Service | None:
        reply = self.ask(ports.http_greeting("/", self.context.client.target.host))
        if reply.startswith((b"\x15\x03", b"\x16\x03")):
            return Service("something that uses encryption, such as a web app", OTHER)
        if not (answer := _http(reply)):
            return None
        status, server, data = answer
        if status == 200 and isinstance(data, dict) and "cluster_name" in data and "version" in data:
            return Service("Elasticsearch or OpenSearch database", OPEN, DATABASE)
        if status == 401 and (b"security_exception" in reply or b"OpenSearch Security" in reply):
            return Service("Elasticsearch or OpenSearch database", LOGIN, DATABASE)
        if status == 200 and isinstance(data, dict) and "couchdb" in data:
            names = self.http("/_all_dbs")
            return Service("CouchDB database", OPEN if names and names[0] == 200 and isinstance(names[2], list) else LOGIN, DATABASE)
        if self.number == 2375 and (docker := self.http("/version")) and docker[0] == 200 and "ApiVersion" in docker[2]:
            return Service("Docker control", OPEN, CONTROL)
        return Service(f"a web server ({server})" if server else "a web server", OTHER)


def _identify(context: Context, number: int) -> Service:
    try:
        return _Port(context, number).identify()
    except (FetchError, IndexError, ValueError):
        return NOBODY


_RULES = {(OPEN, DATABASE): "PORTS-001", (OPEN, CONTROL): "PORTS-002", (LOGIN, DATABASE): "PORTS-003", (LOGIN, CONTROL): "PORTS-004", (LOGIN, SHELL): "PORTS-005"}


def run(context: Context) -> Outcome:
    client, outcome = context.client, Outcome()
    if client.target.is_local:
        outcome.skipped = "This site runs on this computer, so its other ports are your own programs. Scan the published site to check its server."
        return outcome
    if not context.host_known:
        outcome.problem("WAPT couldn't look up who hosts this site, so it left the server's ports alone.")
        return outcome
    if context.host and context.host.shared:
        outcome.skipped = f"{context.host.name} runs this server for many sites, so its open ports aren't yours to fix. {context.host.why}"
        return outcome

    tried = ports.ports_for(context.kind)
    own = client.target.port
    is_open = client.open_ports(tuple(dict.fromkeys((*tried, own))))
    if own not in client.open_ports((own,)):
        outcome.problem("The server stopped answering while its ports were tried. It may block scanners, so nothing can be said about them.")
        return outcome
    found = [number for number in sorted(is_open) if number not in ports.WEB and number != own]
    if len(found) >= 10 and len(found) > len(tried) / 4:
        outcome.gap(f"{len(found)} of {len(tried)} ports seem open. That's usually a firewall that answers for all of them, so none were judged.")
        return outcome
    outcome.looked(*(f"port {number}" for number in tried))
    if len(found) > MAX_ASKED:
        outcome.gap(f"{len(found)} ports are open. WAPT only asked the first {MAX_ASKED} what they are.")
    with ThreadPoolExecutor(8) as pool:
        services = dict(zip(found, pool.map(lambda number: _identify(context, number), found[:MAX_ASKED]), strict=False))

    base = client.target.host
    others: list[tuple[int, str]] = []
    unknown: list[tuple[int, str]] = []
    for number in found:
        service = services.get(number, NOBODY)
        if rule := _RULES.get((service.door, service.group)):
            said = [("It said", service.said)] if service.said else []
            how = "let WAPT in without a password" if service.door == OPEN else "asked for a login, or turned WAPT away without one"
            outcome.add(
                context.rules[rule], f"{base}, port {number}", ("Service", service.name),
                ("Confirmed", f"It answered the way this service does, and {how}."), *said,
                subject=f"port {number}", about=f"port {number}", places=[f"port {number}"],
            )  # fmt: skip
        elif service.door == OTHER:
            others.append((number, service.name))
        else:
            unknown.append((number, f"often {ports.USUAL[number]}" if number in ports.USUAL else "no usual use"))
    web = [(number, "web pages") for number in sorted(is_open) if number in ports.WEB or number == own]
    for rule, listed in (("PORTS-006", others), ("PORTS-007", unknown), ("PORTS-008", web)):
        if listed:
            outcome.add(
                context.rules[rule], base, ("Open ports", "\n".join(f"{number}: {name}" for number, name in listed)),
                about="ports", places=[f"port {number}" for number, _ in listed],
            )  # fmt: skip

    if set(ports.CONTROL_PANELS) & set(found):
        outcome.note("The server seems to have a hosting control panel. If you share it with other sites, its ports are up to the hosting company.")
    elif context.host is None:
        outcome.note("WAPT couldn't tell who hosts this site. If you share the server with other sites, its ports are up to the hosting company.")
    outcome.note(f"{len(tried)} ports were tried at the one address this site uses. A port that didn't answer within two seconds counts as closed.")
    return outcome
