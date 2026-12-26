"""Questions to public services about a site's domain. Only used if outside lookups are on in Settings.

rdap.org gets the domain's name, crt.sh gets the domain's name, and Shodan gets the server's address. Nothing else is
sent: no findings, no keys and nothing about the person who runs WAPT. What comes back is untrusted text.
"""

from __future__ import annotations

import json
import re
import ssl
import urllib.error
import urllib.request
from collections.abc import Callable
from datetime import datetime
from urllib.parse import quote, urlsplit

import certifi

from wapt.urls import normalise_host

GetJson = Callable[[str], object]  # returns None if the service knows nothing, and raises OSError or ValueError if it fails
SERVICES = frozenset({"rdap.org", "crt.sh", "internetdb.shodan.io"})  # nobody else is ever asked
TIMEOUT, MAX_BYTES, MAX_NAMES = 15, 8_000_000, 50


class _HttpsOnly(urllib.request.HTTPRedirectHandler):
    """rdap.org answers by pointing to the registry that knows the domain."""

    max_redirections = 3

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if req.host != "rdap.org" and req.origin_req_host != "rdap.org" or not newurl.startswith("https://"):
            raise urllib.error.URLError("a redirect that isn't expected")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def get_json(address: str) -> object:
    parts = urlsplit(address)
    if parts.scheme != "https" or parts.netloc not in SERVICES:
        raise ValueError("not one of the services WAPT may ask")
    context = ssl.create_default_context(cafile=certifi.where())
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=context), _HttpsOnly())
    request = urllib.request.Request(address, headers={"User-Agent": "WAPT", "Accept": "application/json"})
    try:
        with opener.open(request, timeout=TIMEOUT) as reply:
            body = reply.read(MAX_BYTES + 1)
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return None
        raise
    if len(body) > MAX_BYTES:
        raise ValueError("the answer is too big")
    return json.loads(body)


def _day(text: object) -> str | None:
    try:
        return datetime.fromisoformat(str(text)).date().isoformat()
    except ValueError:
        return None


def registration(zone: str, ask: GetJson) -> dict | None:
    """Who a domain is registered with and until when. `zone` may be a part of the registered domain, such as eu.myapp.com."""
    labels = zone.split(".")
    for start in range(min(3, len(labels) - 1)):
        name = ".".join(labels[start:])
        data = ask(f"https://rdap.org/domain/{quote(name)}")
        if not isinstance(data, dict):
            continue
        events = {e.get("eventAction"): _day(e.get("eventDate")) for e in data.get("events") or [] if isinstance(e, dict)}
        found = {"name": name, "registrar": _registrar(data), "registered": events.get("registration"), "expires": events.get("expiration")}
        return found if any((found["registrar"], found["registered"], found["expires"])) else None
    return None


def _registrar(data: dict) -> str | None:
    for entity in data.get("entities") or []:
        if isinstance(entity, dict) and "registrar" in (entity.get("roles") or []):
            try:
                return next(str(item[3]) for item in entity["vcardArray"][1] if item[0] == "fn") or None
            except (KeyError, IndexError, TypeError, StopIteration):
                return None
    return None


def subdomains(domain: str, ask: GetJson) -> list[str]:
    """Names under a domain that ever got an HTTPS certificate. Certificates are public, so this list is too."""
    data = ask(f"https://crt.sh/?q={quote('%.' + domain)}&output=json")
    names = set()
    for entry in data if isinstance(data, list) else []:
        for name in str(entry.get("name_value", "") if isinstance(entry, dict) else "").split("\n"):
            name = name.strip().lower().removeprefix("*.")
            if name.endswith(f".{domain}") and re.fullmatch(r"[a-z0-9._-]+", name):
                names.add(normalise_host(name))
    return sorted(names)


def seen_ports(address: str, ask: GetJson) -> list[int]:
    """Ports that Shodan saw open on this address at some point. WAPT hasn't checked them."""
    data = ask(f"https://internetdb.shodan.io/{quote(address)}")
    ports = data.get("ports") if isinstance(data, dict) else None
    return sorted({port for port in ports if type(port) is int and 0 < port < 65_536}) if isinstance(ports, list) else []
