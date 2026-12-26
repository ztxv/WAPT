"""Site ownership for the dashboard, CLI and scans.

A site is verified once. verify checks the host's DNS TXT records without contacting
its web server, and a success is saved in proofs.json next to the tokens. After that,
Verifier.prove accepts the saved proof, so scans don't look in DNS again.
Remove a site's entry from proofs.json to make WAPT ask for proof again.
"""

from __future__ import annotations

import hmac
import json
import secrets
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Literal

from wapt.commands import command
from wapt.errors import ConfigError, OwnershipError, ScopeError
from wapt.files import write_text_atomic
from wapt.urls import Url, is_local_host

if TYPE_CHECKING:
    from wapt.client import SafeClient
    from wapt.scope import Site

DEFAULT_TOKEN_FILE = Path(".wapt") / "tokens.json"
DNS_LABEL = "_wapt"
_PREFIX = "wapt-verification="


# -- live checks -------------------------------------------------------------------------


@dataclass(frozen=True)
class VerifiedToken:
    how: Literal["dns"]
    token: str


class Verifier:
    """Accept a site that was verified before, and check any other in DNS."""

    def __init__(self, token_file: Path, txt_lookup: Callable[[str], list[str]]):
        self._token_file = token_file
        self._txt_lookup = txt_lookup
        self._verified: set[str] = set()

    def prove(self, url: Url, *, fresh: bool = False) -> VerifiedToken | None:
        """Return what a DNS check found, or None if none was needed. `fresh` ignores earlier proofs."""
        if url.is_local:
            return None
        if not fresh and (url.host in self._verified or url.host in load_proofs(self._token_file)):
            self._verified.add(url.host)
            return None

        proof = verify(url.host, self._token_file, self._txt_lookup)
        remember_proof(self._token_file, url.host, proof.how)
        self._verified.add(url.host)
        return proof


def check_site(client: SafeClient) -> VerifiedToken:
    """The dashboard's Check again action uses a fresh, scope-checked client."""
    proof = client.prove_ownership(client.target, fresh=True)
    if proof is None:
        raise ScopeError(f"{client.target.host} is local and needs no ownership token.")
    return proof


def lookup_txt(name: str) -> list[str]:
    """Return a name's DNS TXT records. An empty list covers 'none' and 'lookup failed' alike."""
    import dns.exception
    import dns.resolver

    try:
        answer = dns.resolver.resolve(name, "TXT", lifetime=5)
    except dns.exception.DNSException:
        return []
    return [b"".join(record.strings).decode("ascii", "replace") for record in answer]


def _matched_token(candidate: str, token: str) -> str | None:
    text = candidate.strip()
    if hmac.compare_digest(text.encode(), proof_text(token).encode()):
        return text.removeprefix(_PREFIX)
    return None


def verify(
    host: str,
    token_file: Path,
    txt_lookup: Callable[[str], list[str]] = lookup_txt,
) -> VerifiedToken:
    """Require the exact token in a DNS TXT record for this host."""
    token = load_tokens(token_file).get(host)
    if token is None:
        raise OwnershipError(
            f"Refused: you haven't proved that {host} is yours. "
            f"Run this and follow the steps it prints: {command(f'token {host}')}"
        )
    for record in txt_lookup(f"{DNS_LABEL}.{host}"):
        if matched := _matched_token(record, token):
            return VerifiedToken("dns", matched)
    raise OwnershipError(
        f"Refused: no matching TXT record at {DNS_LABEL}.{host}. "
        f"Run {command(f'token {host}')} for instructions."
    )


# -- tokens -------------------------------------------------------------------------------


def proof_text(token: str) -> str:
    return _PREFIX + token


def load_tokens(path: Path) -> dict[str, str]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    except (OSError, ValueError):
        raise ConfigError(f"The token file {path} can't be read. Delete it and make a new token.") from None
    if not isinstance(data, dict) or not all(isinstance(v, str) and len(v) >= 32 for v in data.values()):
        raise ConfigError(f"The token file {path} is damaged. Delete it and make a new token.")
    return data


def create_token(host: str, path: Path, *, renew: bool = False) -> str:
    """Return the host's token, making one if needed. The same token is kept until renewed."""
    if is_local_host(host):
        raise ScopeError(f"{host} is this computer, so it needs no ownership token.")
    tokens = load_tokens(path)
    if renew or host not in tokens:
        tokens[host] = secrets.token_hex(24)
        write_text_atomic(path, json.dumps(tokens, indent=2, sort_keys=True) + "\n")
    return tokens[host]


# -- saved status and scan requests -------------------------------------------------------


def site_entry(site: Site, proofs: dict[str, dict]) -> dict:
    local = is_local_host(site.host)
    return {"host": site.host, "name": site.name, "url": site.url, "local": local, "proven": local or site.host in proofs}


def require_previous_proof(target: Url, token_file: Path) -> None:
    """The dashboard refuses to queue a job for a site that was never verified."""
    if not target.is_local and target.host not in load_proofs(token_file):
        raise OwnershipError(f"Refused: WAPT hasn't found the token on {target.host} yet, so it can't tell that the site is yours.")


def _proofs_file(token_file: Path) -> Path:
    return token_file.with_name("proofs.json")


def load_proofs(token_file: Path) -> dict[str, dict]:
    """Which sites have been verified. A file that can't be read counts as none."""
    try:
        data = json.loads(_proofs_file(token_file).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return {host: entry for host, entry in data.items() if isinstance(entry, dict)} if isinstance(data, dict) else {}


def remember_proof(token_file: Path, host: str, how: str) -> None:
    """Note how and when a site was verified."""
    proofs = load_proofs(token_file)
    proofs[host] = {"how": how, "when": datetime.now(UTC).isoformat(timespec="seconds")}
    write_text_atomic(_proofs_file(token_file), json.dumps(proofs, indent=2, sort_keys=True) + "\n")


# -- instructions for the dashboard and CLI -----------------------------------------------


def challenge(site: Site, token_file: Path) -> dict:
    """Return DNS instructions without contacting the site."""
    host = site.host
    text = proof_text(create_token(host, token_file))
    return {
        **site_entry(site, load_proofs(token_file)),
        "dns": {"type": "TXT", "name": f"{DNS_LABEL}.{host}", "value": text},
    }


def instructions(host: str, token: str) -> str:
    return f"""Ownership token for {host}

Add a DNS record where you manage your domain:
  Type:  TXT
  Name:  {DNS_LABEL}.{host}
  Value: {proof_text(token)}

The token isn't a password. It only shows that you can change this site, so it's fine for
other people to see it. You can remove it once WAPT has verified the site."""
