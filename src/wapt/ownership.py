"""Proof of ownership for sites that aren't on this computer.

WAPT makes a random token for a host. The owner publishes it either in a DNS TXT record or
in a file under /.well-known/. Only someone who controls the site can do that.
"""

from __future__ import annotations

import hmac
import json
import secrets
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

from wapt.commands import command
from wapt.errors import ConfigError, OwnershipError, ScopeError
from wapt.files import write_text_atomic
from wapt.urls import is_local_host

DEFAULT_TOKEN_FILE = Path(".wapt") / "tokens.json"
WELL_KNOWN_PATH = "/.well-known/wapt-verification.txt"
DNS_LABEL = "_wapt"
_PREFIX = "wapt-verification="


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


def lookup_txt(name: str) -> list[str]:
    """Return a name's DNS TXT records. An empty list covers 'none' and 'lookup failed' alike."""
    import dns.exception
    import dns.resolver

    try:
        answer = dns.resolver.resolve(name, "TXT", lifetime=5)
    except dns.exception.DNSException:
        return []
    return [b"".join(record.strings).decode("ascii", "replace") for record in answer]


def _matches(candidate: str, token: str) -> bool:
    return hmac.compare_digest(candidate.strip().encode(), proof_text(token).encode())


def verify(
    host: str,
    token_file: Path,
    fetch_file: Callable[[], str | None],
    txt_lookup: Callable[[str], list[str]] = lookup_txt,
) -> str:
    """Raise OwnershipError unless the host publishes its token. Returns how it was proved.

    DNS is tried first because it involves no contact with the site at all.
    """
    token = load_tokens(token_file).get(host)
    if token is None:
        raise OwnershipError(
            f"Refused: you haven't proved that {host} is yours. "
            f"Run this and follow the steps it prints: {command(f'token {host}')}"
        )
    if any(_matches(record, token) for record in txt_lookup(f"{DNS_LABEL}.{host}")):
        return "dns"
    body = fetch_file()
    if body is not None and _matches(body, token):
        return "file"
    raise OwnershipError(
        f"Refused: the ownership token for {host} was not found in DNS ({DNS_LABEL}.{host}) "
        f"or at {WELL_KNOWN_PATH}. Nothing else on the site was requested. "
        f"To see the steps again: {command(f'token {host}')}"
    )


def file_url(host: str) -> str:
    return f"https://{f'[{host}]' if ':' in host else host}{WELL_KNOWN_PATH}"


# -- remembering which sites were proven -----------------------------------------------------
# This is only for display. The engine never reads it to decide anything: it looks for the token every time.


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
