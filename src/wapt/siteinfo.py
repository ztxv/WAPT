"""What WAPT knows about a site besides its problems: its DNS records, who hosts it and what it's built with.

Everything here is information, never a finding. A guess says that it is one, and why.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

from wapt import outside
from wapt.builtwith import find_tools
from wapt.hosting import Host, find_host, handed_out_by
from wapt.masking import clean
from wapt.site import SiteContent

RECORDS = ("A", "AAAA", "CNAME", "MX", "TXT", "CAA")
DNS_SECONDS = 4


def lookup(name: str, kind: str) -> list[str]:
    """A name's DNS records of one type. ZONE is the domain it belongs to. An empty list covers 'none' and 'failed' alike."""
    import dns.exception
    import dns.resolver
    import dns.reversename

    resolver = dns.resolver.Resolver()
    resolver.lifetime = DNS_SECONDS
    try:
        if kind == "ZONE":
            return [dns.resolver.zone_for_name(name, resolver=resolver, lifetime=DNS_SECONDS).to_text(omit_final_dot=True)]
        answer = resolver.resolve(dns.reversename.from_address(name) if kind == "PTR" else name, kind)
    except (dns.exception.DNSException, OSError, ValueError):
        return []
    if kind == "TXT":
        return ["".join(part.decode("utf-8", "replace") for part in record.strings) for record in answer]
    return [record.to_text().rstrip(".") for record in answer]


@dataclass(frozen=True)
class Lookups:
    """Where answers come from. Tests put their own here."""

    dns: Callable[[str, str], list[str]] | None = None
    get_json: outside.GetJson | None = None


@dataclass(frozen=True)
class SiteInfo:
    data: dict  # the site_info part of a result
    host: Host | None  # the port check uses this to leave shared machines alone


def describe(site: SiteContent, address: str | None, *, use_outside: bool, lookups: Lookups = Lookups()) -> SiteInfo:
    """`address` is the IP address that WAPT read the site from."""
    base, dns, ask = site.base, lookups.dns or lookup, lookups.get_json or outside.get_json
    info: dict = {"hosted_by": None, "built_with": [_known(tool) for tool in find_tools(site)], "dns": [], "outside": None}
    if base.is_local or _is_number(base.host):
        return SiteInfo(info, None)

    questions = [(base.host, kind) for kind in RECORDS] + [(base.host, "ZONE")] + ([(address, "PTR")] if address else [])
    with ThreadPoolExecutor(len(questions)) as pool:
        answers = dict(zip((kind for _, kind in questions), pool.map(lambda question: sorted(dns(*question)), questions), strict=True))
    zone = next(iter(answers["ZONE"]), None)
    records = [{"type": kind, "name": base.host, "value": clean(value)} for kind in RECORDS for value in answers[kind]]
    given_by = handed_out_by(base.host)
    if zone and not given_by:
        records += [{"type": "NS", "name": clean(zone), "value": clean(value)} for value in sorted(dns(zone, "NS"))]
    info["dns"] = records[:60]

    addresses = [address] if address else answers["A"] + answers["AAAA"]
    host = find_host(base.host, site.start.response, addresses, answers["CNAME"], answers.get("PTR", []))
    info["hosted_by"] = _known(host) if host else None
    if use_outside:
        info["outside"] = _ask_outside(base.host, zone, address, host, given_by, ask)
    return SiteInfo(info, host)


def _known(thing) -> dict:
    return {"name": clean(thing.name, limit=80), "sure": thing.sure, "why": clean(thing.why)}


def _is_number(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def _ask_outside(name: str, zone: str | None, address: str | None, host: Host | None, given_by: str | None, ask: outside.GetJson) -> dict:
    """What public services say. One that doesn't answer costs only its own part."""
    found: dict = {"domain": None, "subdomains": [], "seen_ports": [], "notes": []}

    def attempt(service: str, question: Callable[[], object]) -> object:
        try:
            return question()
        except Exception as error:  # whatever a service sends back, it must never stop a scan
            found["notes"].append(f"{service} didn't give a usable answer ({type(error).__name__}).")
            return None

    if given_by:
        found["notes"].append(f"{given_by} gave out this address, so it has no registration or subdomains of its own to look up.")
    elif zone and "." in zone:
        domain = attempt("rdap.org", lambda: outside.registration(zone, ask))
        if isinstance(domain, dict):
            found["domain"] = {key: clean(value, limit=200) if value else None for key, value in domain.items()}
        names = attempt("crt.sh", lambda: outside.subdomains(domain["name"] if isinstance(domain, dict) else zone, ask)) or []
        found["subdomains"] = [other for other in names if other != name][: outside.MAX_NAMES]
        if len(names) > outside.MAX_NAMES:
            found["notes"].append(f"crt.sh knows {len(names)} subdomains. The first {outside.MAX_NAMES} are listed.")
    if host and host.shared:
        found["notes"].append(f"Shodan wasn't asked, because the server belongs to {host.name} and is shared by many sites.")
    elif address:
        found["seen_ports"] = attempt("Shodan", lambda: outside.seen_ports(address, ask)) or []
    found["notes"].sort()
    return found
