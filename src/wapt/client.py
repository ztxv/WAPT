"""The only code in WAPT that opens a network connection to a site.

SafeClient enforces ScanPolicy on every request and every step of a redirect.
The transport receives the exact request the policy approved.

For each request, in this order:
  1. the method and headers must be on the short read-only list
  2. the host must be in the scope file, on a port this scan is about
  3. the page must not be on the owner's list of pages to skip
  4. a host that isn't this computer must have been verified as yours, now or before
  5. the request must fit in the scan's allowance, and waits its turn under the rate limit
  6. the connection goes to an address checked once per scan, so DNS can't switch it later

There are two exceptions, for two checks that are off until somebody turns them on. Both need the site itself to be allowed and
verified first. open_ports and greet_port try other ports of the site's own server; ports.py lists them, and what may be said.
ask_database may ask the Supabase or Firebase project in the site's own code a few fixed questions, listed in databases.py.
"""

from __future__ import annotations

import http.client
import ipaddress
import logging
import socket
import ssl
import time
import zlib
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

import certifi

from wapt import __version__, authorization, ownership
from wapt.errors import FetchError, RequestLimitError, ScopeError
from wapt.scope import Limits, Scope
from wapt.skip import is_skipped
from wapt.urls import Url

log = logging.getLogger("wapt.client")

USER_AGENT = f"WAPT/{__version__} (web app security scanner; run by the site's owner)"
PORT_SECONDS = 2  # how long a port gets to answer
PORTS_PER_REQUEST = 5  # opening a port is much less work for a server than a page, so it goes this much faster
MAX_REDIRECTS = 5
MAX_BODY = 5_000_000
_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})


@dataclass(frozen=True)
class Response:
    url: Url
    status: int
    headers: tuple[tuple[str, str], ...]
    body: bytes = b""
    cut_short: bool = False  # the body was longer than we were willing to read
    history: tuple[Response, ...] = ()  # the redirects that led here

    def get_all(self, name: str) -> list[str]:
        return [value for key, value in self.headers if key.lower() == name.lower()]

    def header(self, name: str) -> str | None:
        values = self.get_all(name)
        return ", ".join(values) if values else None

    @property
    def is_html(self) -> bool:
        kind = (self.header("Content-Type") or "").lower()
        return "html" in kind or self.body[:200].lstrip().lower().startswith((b"<!doctype html", b"<html"))

    @property
    def redirect_target(self) -> str | None:
        return self.header("Location") if self.status in _REDIRECT_STATUSES else None

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", "replace")


def _resolve(host: str, port: int) -> list[str]:
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return list(dict.fromkeys(str(info[4][0]) for info in infos))


def _connect(address: str, port: int, timeout: float) -> socket.socket:
    return socket.create_connection((address, port), timeout)


class SafeClient:
    """`resolve`, `connect`, `txt_lookup`, `clock` and `sleep` exist so tests can run offline."""

    def __init__(
        self,
        scope: Scope,
        target: Url,
        *,
        token_file: Path = ownership.DEFAULT_TOKEN_FILE,
        http_port: int | None = None,
        local_ca_file: Path | None = None,
        skip_pages: tuple[str, ...] = (),
        resolve: Callable[[str, int], list[str]] = _resolve,
        connect: Callable[[str, int, float], socket.socket] = _connect,
        txt_lookup: Callable[[str], list[str]] = ownership.lookup_txt,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ):
        self.scope = scope
        self.target = target
        self.limits: Limits = scope.limits
        self.requests_sent = 0
        self._policy = authorization.ScanPolicy(
            scope, target, http_port, ownership.Verifier(token_file, txt_lookup), self._reserve, skip_pages
        )
        self._local_ca_file = local_ca_file
        self._skip_pages = skip_pages
        self._resolve, self._connect = resolve, connect
        self._clock, self._sleep = clock, sleep
        self._addresses: dict[str, list[str]] = {}
        self._tls: dict[bool, ssl.SSLContext] = {}
        self._next_slot = clock()

    # -- rules ---------------------------------------------------------------------------

    def check_allowed(self, url: Url) -> None:
        """Raise ScopeError unless this address may be contacted. Sends nothing."""
        self._policy.require_destination(url)

    def skips(self, url: Url) -> bool:
        """Whether the owner told WAPT not to open this page. A request to it would be refused anyway."""
        return is_skipped(url.path, self._skip_pages)

    def address_of(self, host: str) -> str | None:
        """The IP address this scan has been reading a host from, if it has."""
        return next(iter(self._addresses.get(host, [])), None)

    def prove_ownership(self, url: Url, *, fresh: bool = False) -> ownership.VerifiedToken | None:
        return self._policy.target(url, fresh=fresh).require()

    def _pinned_addresses(self, url: Url) -> list[str]:
        """Look the host up once per scan and refuse addresses that don't fit the kind of host."""
        if url.host not in self._addresses:
            try:
                addresses = self._resolve(url.host, url.port)
            except OSError:
                raise FetchError("dns", f"The name {url.host} could not be found.") from None
            if not addresses:
                raise FetchError("dns", f"The name {url.host} could not be found.")
            for address in addresses:
                ip = ipaddress.ip_address(address.split("%")[0])
                if url.is_local and not ip.is_loopback:
                    raise ScopeError(f"Refused: {url.host} should be this computer but points to {ip}.")
                if not url.is_local and not ip.is_global:
                    raise ScopeError(
                        f"Refused: {url.host} points to {ip}, which is a private network address."
                    )
            # IPv4 first: on Windows, trying ::1 when nothing listens there wastes seconds.
            self._addresses[url.host] = sorted(addresses, key=lambda a: ":" in a)
        return self._addresses[url.host]

    def _take_turn(self) -> None:
        if self.requests_sent >= self.limits.max_requests:
            raise RequestLimitError(
                f"The scan reached its limit of {self.limits.max_requests} requests."
            )
        now = self._clock()
        if now < self._next_slot:
            self._sleep(self._next_slot - now)
        self._next_slot = max(now, self._next_slot) + 1 / self.limits.requests_per_second
        self.requests_sent += 1

    # -- sending -------------------------------------------------------------------------

    def _reserve(self, url: Url) -> list[str]:
        addresses = self._pinned_addresses(url)
        self._take_turn()
        return addresses

    def fetch(
        self,
        url: Url,
        *,
        method: str = "GET",
        headers: dict[str, str] | None = None,
        follow: bool = True,
        max_bytes: int = MAX_BODY,
    ) -> Response:
        """Send one read-only request, following redirects only while they stay in scope."""
        headers = dict(headers or {})
        history: list[Response] = []
        while True:
            decision = self._policy.request(url, method, headers, max_bytes)
            reply = self._send(decision.require())
            location = reply.redirect_target
            if not follow or location is None:
                return Response(
                    reply.url, reply.status, reply.headers, reply.body, reply.cut_short, tuple(history)
                )
            history.append(reply)
            if len(history) > MAX_REDIRECTS:
                raise FetchError("redirects", f"{history[0].url.display} redirects too many times.")
            url = url.join(location)

    def open_ports(self, ports: tuple[int, ...]) -> set[int]:
        """Which of these ports accept a connection. Nothing is sent, and each connection is closed at once."""
        self._policy.port(ports).require()
        address = self._pinned_addresses(self.target)[0]

        def is_open(port: int) -> bool:
            try:
                self._connect(address, port, PORT_SECONDS).close()
            except OSError:
                return False
            return True

        pause = 1 / (self.limits.requests_per_second * PORTS_PER_REQUEST)
        with ThreadPoolExecutor(50) as pool:
            answers = {}
            for port in ports:
                answers[port] = pool.submit(is_open, port)
                self._sleep(pause)
            return {port for port, answer in answers.items() if answer.result()}

    def greet_port(self, port: int, message: bytes) -> bytes:
        """Say one greeting to a port and return the first few thousand bytes of the answer. An empty greeting only listens."""
        self._policy.port((port,), message).require()
        address = self._pinned_addresses(self.target)[0]
        log.info("port %s on %s", port, self.target.host)
        reply, deadline = b"", self._clock() + 3 * PORT_SECONDS
        try:
            with self._connect(address, port, PORT_SECONDS) as sock:
                sock.settimeout(PORT_SECONDS)
                if message:
                    sock.sendall(message)
                while len(reply) < 4096 and self._clock() < deadline and (chunk := sock.recv(4096)):
                    reply += chunk
                    sock.settimeout(0.5)  # it has started to talk, so the rest comes quickly
        except OSError:
            pass  # silence is an answer too
        return reply

    def ask_database(self, url: Url, *, method: str = "GET", headers: dict[str, str] | None = None) -> Response:
        """Ask the site's database one of the questions in databases.py. Redirects aren't followed."""
        return self._send(self._policy.database(url, method, dict(headers or {}), MAX_BODY).require())

    def _send(self, request: authorization.ApprovedRequest) -> Response:
        url, method = request.url, request.method
        log.info("%s %s", method, url.display)
        connection = http.client.HTTPConnection(url.host, url.port, timeout=self.limits.timeout_seconds)
        try:
            connection.sock = self._open(url, request.addresses)
            connection.putrequest(method, url.request_path, skip_host=True, skip_accept_encoding=True)
            for name, value in {
                "Host": url.host_header,
                "User-Agent": USER_AGENT,
                "Accept": "*/*",
                "Accept-Encoding": "gzip, identity",
                "Connection": "close",
                **dict(request.headers),
            }.items():
                connection.putheader(name, value)
            connection.endheaders()
            raw = connection.getresponse()
            body, cut_short = self._read(raw, request.max_bytes)
            return Response(url, raw.status, tuple(raw.getheaders()), body, cut_short)
        except TimeoutError:
            raise FetchError("timeout", f"{url.display} took too long to answer.") from None
        except ConnectionRefusedError:
            raise FetchError("refused", f"Nothing is answering at {url.origin}.") from None
        except ssl.SSLCertVerificationError as error:
            raise FetchError(
                "tls", f"The HTTPS certificate for {url.host} isn't trusted: {error.verify_message}."
            ) from None
        except ssl.SSLError:
            raise FetchError("tls", f"A secure connection to {url.origin} could not be made.") from None
        except (OSError, http.client.HTTPException, zlib.error, ValueError) as error:
            raise FetchError(
                "protocol", f"{url.display} gave an answer that couldn't be read ({type(error).__name__})."
            ) from None
        finally:
            connection.close()

    def _open(self, url: Url, addresses: tuple[str, ...]) -> socket.socket:
        failure: OSError = ConnectionRefusedError()
        for address in addresses:
            try:
                sock = self._connect(address, url.port, self.limits.timeout_seconds)
            except OSError as error:
                failure = error
                continue
            self._addresses[url.host] = [address]  # stay on the address that worked
            if url.scheme == "http":
                return sock
            try:
                return self._tls_for(url).wrap_socket(sock, server_hostname=url.host)
            except BaseException:
                sock.close()
                raise
        raise failure

    def _tls_for(self, url: Url) -> ssl.SSLContext:
        """Certificates are always verified. An extra one is trusted only on this computer."""
        if url.is_local not in self._tls:
            context = ssl.create_default_context(cafile=certifi.where())
            context.load_default_certs()
            if self._local_ca_file and url.is_local:
                context.load_verify_locations(self._local_ca_file)
            self._tls[url.is_local] = context
        return self._tls[url.is_local]

    def _read(self, raw: http.client.HTTPResponse, max_bytes: int) -> tuple[bytes, bool]:
        """Read up to max_bytes, unpacking gzip, and give up on answers that drip in forever."""
        deadline = self._clock() + 3 * self.limits.timeout_seconds
        packed = (raw.getheader("Content-Encoding") or "").strip().lower()
        if packed not in ("", "identity", "gzip"):
            raise ValueError("unsupported compression")
        unpack = zlib.decompressobj(wbits=31) if packed == "gzip" else None
        body = b""
        while chunk := raw.read1(65_536):
            body += unpack.decompress(chunk, max_bytes + 1 - len(body)) if unpack else chunk
            if len(body) > max_bytes:
                return body[:max_bytes], True
            if self._clock() > deadline:
                raise TimeoutError
        if raw.length:
            raise ValueError("connection closed early")
        return body, False
