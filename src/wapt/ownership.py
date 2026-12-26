"""Site ownership for the dashboard, CLI and scans.

Start at Verifier.prove for a live check. Each SafeClient has its own verifier.
verify tries DNS first, then the file at WELL_KNOWN_PATH through the same client.
The dashboard uses saved proofs to list sites and queue jobs. Every new scan
checks the site again before reading it.
"""

from __future__ import annotations

import hmac
import json
import logging
import secrets
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Literal

from wapt.commands import command
from wapt.errors import ConfigError, FetchError, OwnershipError, ScopeError
from wapt.files import write_text_atomic
from wapt.urls import Url, is_local_host

if TYPE_CHECKING:
    from wapt.client import Response, SafeClient
    from wapt.scope import Site

    ReadChallenge = Callable[[Url], Response]

log = logging.getLogger("wapt.client")

DEFAULT_TOKEN_FILE = Path(".wapt") / "tokens.json"
WELL_KNOWN_PATH = "/.well-known/wapt-verification.txt"
DNS_LABEL = "_wapt"
_PREFIX = "wapt-verification="


# -- live checks -------------------------------------------------------------------------


@dataclass(frozen=True)
class VerifiedToken:
    how: Literal["dns", "file"]
    token: str


class ProofPending(OwnershipError):
    """A retryable check still fails the ownership requirement."""

    def __init__(self, reason: Literal["file_missing", "verification_timeout"], message: str):
        super().__init__(message)
        self.reason = reason


class Verifier:
    """Reuse a successful check only within the client that made it."""

    def __init__(self, token_file: Path, txt_lookup: Callable[[str], list[str]]):
        self._token_file = token_file
        self._txt_lookup = txt_lookup
        self._verified: set[str] = set()

    def prove(self, url: Url, read_challenge: ReadChallenge) -> VerifiedToken | None:
        if url.is_local or url.host in self._verified:
            return None

        try:
            proof = verify(url.host, self._token_file, lambda: _fetch_file(url, read_challenge), self._txt_lookup)
        except OwnershipError:
            remember_proof(self._token_file, url.host, None)
            raise
        remember_proof(self._token_file, url.host, proof.how)
        self._verified.add(url.host)
        return proof


def check_site(client: SafeClient) -> VerifiedToken:
    """The dashboard's Check again action uses a fresh, scope-checked client."""
    proof = client.prove_ownership(client.target)
    if proof is None:
        raise ScopeError(f"{client.target.host} is local and needs no ownership token.")
    return proof


def _fetch_file(url: Url, read_challenge: ReadChallenge) -> str | None:
    """Read only the challenge file, without following redirects or accepting partial responses."""
    try:
        reply = read_challenge(url)
    except FetchError as error:
        log.info("Ownership file could not be fetched: %s", error)
        if error.kind == "timeout":
            raise ProofPending(
                "verification_timeout", f"The verification request to {url.host} timed out. Try again."
            ) from error
        return None
    if reply.status == 404:
        raise ProofPending(
            "file_missing", f"The verification file was not found at {url.host}{WELL_KNOWN_PATH} (404)."
        )
    return reply.text if reply.status == 200 and not reply.cut_short else None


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
    fetch_file: Callable[[], str | None],
    txt_lookup: Callable[[str], list[str]] = lookup_txt,
) -> VerifiedToken:
    """Raise OwnershipError unless the host publishes its exact token.

    DNS is tried first because it involves no contact with the site at all.
    """
    token = load_tokens(token_file).get(host)
    if token is None:
        raise OwnershipError(
            f"Refused: you haven't proved that {host} is yours. "
            f"Run this and follow the steps it prints: {command(f'token {host}')}"
        )
    for record in txt_lookup(f"{DNS_LABEL}.{host}"):
        if matched := _matched_token(record, token):
            return VerifiedToken("dns", matched)
    body = fetch_file()
    if body is not None and (matched := _matched_token(body, token)):
        return VerifiedToken("file", matched)
    raise OwnershipError(
        f"Refused: the ownership token for {host} was not found in DNS ({DNS_LABEL}.{host}) "
        f"or at {WELL_KNOWN_PATH}. Nothing else on the site was requested. "
        f"To see the steps again: {command(f'token {host}')}"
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
    """Only the dashboard requires a previous check before queuing a job."""
    if not target.is_local and target.host not in load_proofs(token_file):
        raise OwnershipError(f"Refused: WAPT hasn't found the token on {target.host} yet, so it can't tell that the site is yours.")


def _proofs_file(token_file: Path) -> Path:
    return token_file.with_name("proofs.json")


def load_proofs(token_file: Path) -> dict[str, dict]:
    """Which sites had their token in place the last time WAPT looked."""
    try:
        data = json.loads(_proofs_file(token_file).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return {host: entry for host, entry in data.items() if isinstance(entry, dict)} if isinstance(data, dict) else {}


def remember_proof(token_file: Path, host: str, how: str | None) -> None:
    """Note how a site was proven, or with None that its token is gone."""
    proofs = load_proofs(token_file)
    if how is None:
        if host not in proofs:
            return
        del proofs[host]
    else:
        proofs[host] = {"how": how, "when": datetime.now(UTC).isoformat(timespec="seconds")}
    write_text_atomic(_proofs_file(token_file), json.dumps(proofs, indent=2, sort_keys=True) + "\n")


# -- instructions for the dashboard and CLI -----------------------------------------------


def file_url(host: str) -> str:
    return f"https://{f'[{host}]' if ':' in host else host}{WELL_KNOWN_PATH}"


def challenge(site: Site, token_file: Path) -> dict:
    """Return the file and DNS instructions without contacting the site."""
    host = site.host
    text = proof_text(create_token(host, token_file))
    return {
        **site_entry(site, load_proofs(token_file)),
        "file": {"address": file_url(host), "path": WELL_KNOWN_PATH, "text": text},
        "dns": {"type": "TXT", "name": f"{DNS_LABEL}.{host}", "value": text},
    }


def instructions(host: str, token: str) -> str:
    return f"""Ownership token for {host}

Do ONE of these, then run your scan.

Option 1: add a file to your site
  Address:  {file_url(host)}
  Contents: {proof_text(token)}
  In most Vite, Next.js and React projects, that means creating this file and deploying:
    public{WELL_KNOWN_PATH}

Option 2: add a DNS record where you manage your domain
  Type:  TXT
  Name:  {DNS_LABEL}.{host}
  Value: {proof_text(token)}

The token isn't a password. It only shows that you can change this site, so it's fine for
other people to see it. You can remove it after scanning."""
