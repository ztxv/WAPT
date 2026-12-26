"""Which ports WAPT may try on a server, what usually uses them, and the few harmless things it may say to one.

`require_harmless` is the rule: a port may be opened, listened to, and sent one of the greetings below. Each greeting is
what a normal program says first. None of them has a password in it, changes anything or asks for data.
"""

from __future__ import annotations

from collections.abc import Iterable
from itertools import chain

from wapt.errors import ScopeError
from wapt.urls import Url

MOST_PORTS = 1000

# The 100 ports of a standard scan: what web apps, their databases and the tools around them usually use.
USUAL = {
    20: "FTP data", 21: "FTP file transfer", 22: "SSH remote login", 23: "Telnet remote login", 25: "email", 53: "DNS", 80: "web pages", 81: "a web tool",
    88: "Windows login", 110: "email", 111: "RPC", 135: "Windows RPC", 139: "Windows file sharing", 143: "email", 161: "network monitoring",
    389: "LDAP user list", 443: "web pages", 445: "Windows file sharing", 465: "email", 514: "log collection", 587: "email", 631: "printing",
    636: "LDAP user list", 873: "rsync file copying", 993: "email", 995: "email", 1080: "a proxy", 1194: "a VPN", 1433: "Microsoft SQL Server database",
    1521: "Oracle database", 1723: "a VPN", 1883: "MQTT messages", 2049: "NFS file sharing", 2082: "the cPanel control panel",
    2083: "the cPanel control panel", 2086: "the cPanel control panel", 2087: "the cPanel control panel", 2181: "ZooKeeper", 2222: "SSH remote login",
    2375: "Docker control", 2376: "Docker control", 2379: "etcd settings store", 2380: "etcd settings store", 3000: "a web app",
    3001: "a web app", 3128: "a proxy", 3306: "MySQL database", 3389: "Windows Remote Desktop", 4000: "a web app", 4200: "a web app",
    4369: "Erlang and RabbitMQ", 4443: "a web app", 5000: "a web app", 5001: "a web app", 5173: "the Vite development server", 5432: "PostgreSQL database",
    5433: "PostgreSQL database", 5555: "a developer tool", 5601: "Kibana", 5672: "RabbitMQ messages", 5900: "VNC screen sharing",
    5901: "VNC screen sharing", 5984: "CouchDB database", 5985: "Windows remote control", 5986: "Windows remote control", 6000: "X11 screen sharing",
    6379: "Redis database", 6443: "Kubernetes control", 7001: "a web app", 7474: "Neo4j database", 7687: "Neo4j database", 8000: "a web app",
    8008: "a web app", 8080: "a web app", 8081: "a web app", 8086: "InfluxDB database", 8088: "a web app", 8123: "ClickHouse database",
    8161: "ActiveMQ", 8443: "a web app", 8500: "Consul settings store", 8883: "MQTT messages", 8888: "a web app or Jupyter notebook",
    9000: "a web app or storage", 9001: "a web app or storage", 9042: "Cassandra database", 9090: "Prometheus monitoring", 9092: "Kafka messages",
    9100: "server monitoring", 9200: "Elasticsearch database", 9300: "Elasticsearch database", 9418: "Git", 10000: "the Webmin control panel",
    10250: "Kubernetes control", 11211: "Memcached database", 15672: "RabbitMQ", 25565: "a game server", 27017: "MongoDB database",
    27018: "MongoDB database", 50000: "a database or build server",
}  # fmt: skip
WEB = (80, 443)
# The ones that do the most harm if they're open by mistake.
RISKY = (21, 22, 23, 445, 1433, 1521, 2049, 2375, 2379, 3306, 3389, 5432, 5900, 5984, 6379, 9200, 9300, 10250, 11211, 27017)
CONTROL_PANELS = (2082, 2083, 2086, 2087)
_RANGES = (
    range(1, 200), range(3000, 3100), range(4000, 4050), range(5000, 5100), range(5900, 5920), range(6000, 6020), range(6370, 6390),
    range(7000, 7100), range(8000, 8200), range(8800, 8900), range(9000, 9100), range(10000, 10100), range(27010, 27030),
)  # fmt: skip


def ports_for(kind: str) -> tuple[int, ...]:
    """Light tries 20 ports and the two that websites use, standard tries 100, and deep tries 1,000."""
    if kind == "light":
        return tuple(sorted({*RISKY, *WEB}))
    if kind == "standard":
        return tuple(USUAL)
    return tuple(sorted(list(dict.fromkeys(chain(USUAL, *_RANGES)))[:MOST_PORTS]))


# -- what may be said ------------------------------------------------------------------------


def _bson(*items: tuple[int, str, bytes]) -> bytes:
    body = b"".join(bytes([kind]) + name.encode() + b"\0" + value for kind, name, value in items)
    return (len(body) + 5).to_bytes(4, "little") + body + b"\0"


def _mongo() -> bytes:
    """`listDatabases` with only names. A database that wants a login refuses it, which is what this is for."""
    one = (1).to_bytes(4, "little")
    command = _bson((16, "listDatabases", one), (8, "nameOnly", b"\1"), (2, "$db", (6).to_bytes(4, "little") + b"admin\0"))
    message = bytes(4) + b"\0" + command
    return (len(message) + 16).to_bytes(4, "little") + one + bytes(4) + (2013).to_bytes(4, "little") + message


def _postgres() -> bytes:
    """Says hello as `postgres` and gives no password. The server says what it wants, or that nothing is needed."""
    text = b"user\0postgres\0database\0postgres\0\0"
    return (len(text) + 8).to_bytes(4, "big") + (196608).to_bytes(4, "big") + text


LISTEN = b""  # say nothing, and see if the server speaks first
REDIS, MEMCACHED, MONGO, POSTGRES = b"PING\r\n", b"version\r\n", _mongo(), _postgres()
VNC = b"RFB 003.008\n"
REMOTE_DESKTOP = bytes.fromhex("030000130ee000000000000100080003000000")
SQL_SERVER = bytes.fromhex("1201002f0000010000001a00060100200001020021000103002200040400260001ff" "00000000000002000000000000")
_GREETINGS = frozenset({LISTEN, REDIS, MEMCACHED, MONGO, POSTGRES, VNC, REMOTE_DESKTOP, SQL_SERVER})
HTTP_PATHS = ("/", "/_all_dbs", "/version")  # CouchDB's list of names, and Docker's version


def http_greeting(path: str, host: str) -> bytes:
    return f"GET {path} HTTP/1.0\r\nHost: {host}\r\nUser-Agent: WAPT (web app security scanner; run by the site's owner)\r\nAccept: */*\r\n\r\n".encode()


def require_harmless(site: Url, ports: Iterable[int], message: bytes = LISTEN) -> None:
    if site.is_local:
        raise ScopeError("Refused: WAPT doesn't try the ports of this computer. They belong to your other programs.")
    if set(ports) - {*ports_for("deep"), site.port}:
        raise ScopeError("Refused: that port isn't on WAPT's list.")
    if message not in _GREETINGS and message not in {http_greeting(path, site.host) for path in HTTP_PATHS}:
        raise ScopeError("Refused: that isn't one of the greetings WAPT may send to a port.")
