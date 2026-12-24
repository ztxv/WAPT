"""Strict URL handling.

Scope decisions are only as good as the code that reads the host name, so URLs are parsed
once, here, into a `Url` whose parts are what actually gets connected to. Anything
ambiguous is rejected instead of guessed at.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import quote, urljoin, urlsplit

from wapt.errors import ScopeError

DEFAULT_PORTS = {"http": 80, "https": 443}
_HOST_NAME = re.compile(r"^(?!-)[a-z0-9_-]{1,63}(?<!-)(\.(?!-)[a-z0-9_-]{1,63}(?<!-))*$")


def normalise_host(host: str) -> str:
    """Return one canonical spelling of a host name or IP address, or raise ScopeError."""
    text = host.strip().lower().rstrip(".")
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        pass
    try:
        text = text.encode("idna").decode("ascii")
    except UnicodeError:
        raise ScopeError(f"{host!r} is not a valid host name.") from None
    if len(text) > 253 or not _HOST_NAME.match(text):
        raise ScopeError(f"{host!r} is not a valid host name.")
    return text


def is_local_host(host: str) -> bool:
    """True only for this computer: 'localhost' or a loopback IP address."""
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


@dataclass(frozen=True, order=True)
class Url:
    scheme: str
    host: str
    port: int
    path: str = "/"
    query: str = ""

    @property
    def is_local(self) -> bool:
        return is_local_host(self.host)

    @property
    def origin(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        suffix = "" if self.port == DEFAULT_PORTS[self.scheme] else f":{self.port}"
        return f"{self.scheme}://{host}{suffix}"

    @property
    def host_header(self) -> str:
        return self.origin.split("://", 1)[1]

    @property
    def request_path(self) -> str:
        return self.path + (f"?{self.query}" if self.query else "")

    @property
    def display(self) -> str:
        """The address without its query string, which can hold tokens or change every time."""
        return self.origin + self.path

    def __str__(self) -> str:
        return self.origin + self.request_path

    def join(self, reference: str) -> Url:
        return parse_url(urljoin(str(self), reference))

    def with_path(self, path: str) -> Url:
        return Url(self.scheme, self.host, self.port, path)


def parse_url(text: str) -> Url:
    text = text.strip()
    if not text or len(text) > 2000:
        raise ScopeError("That address is empty or far too long.")
    if re.search(r"[\x00-\x20\x7f\\]", text):
        raise ScopeError("Addresses can't contain spaces, backslashes or control characters.")
    try:
        parts = urlsplit(text)
        port = parts.port
    except ValueError:
        raise ScopeError("That address can't be read as a URL.") from None
    if parts.scheme not in DEFAULT_PORTS:
        raise ScopeError("Addresses must start with http:// or https://.")
    if "@" in parts.netloc:
        raise ScopeError("Addresses with a user name or password in them are not allowed.")
    if not parts.hostname:
        raise ScopeError("That address has no host name.")
    if port == 0:
        raise ScopeError("Port 0 is not a real port.")
    safe = "/%:@!$&'()*+,;=~-._?"
    return Url(
        scheme=parts.scheme,
        host=normalise_host(parts.hostname),
        port=port or DEFAULT_PORTS[parts.scheme],
        path=quote(parts.path, safe=safe) or "/",
        query=quote(parts.query, safe=safe),
    )


def guess_url(text: str) -> Url:
    """Read an address the way people type it: "localhost:3000" and "myapp.example.com" work too."""
    text = text.strip()
    if re.match(r"(?i)[a-z][a-z0-9+.-]*://", text):
        return parse_url(text)
    url = parse_url(f"http://{text}")
    if url.is_local:
        return url
    return parse_url(f"https://{text}")
