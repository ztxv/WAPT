"""The scope file: the only list of hosts WAPT may contact.

The dashboard may add a site here, or take back one it added. Being listed is never enough: the
engine still refuses a site that isn't on this computer until it finds the owner's token there.
"""

from __future__ import annotations

import ipaddress
import json
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

from wapt.errors import ConfigError, NotInScopeError, ScopeError
from wapt.files import write_text_atomic
from wapt.urls import Url, is_local_host, normalise_host, parse_url

DEFAULT_SCOPE_FILE = Path("scope.toml")

# name: (default, hard maximum). The maximums can't be raised from the scope file.
LIMITS = {
    "requests_per_second": (5, 10),
    "timeout_seconds": (10, 30),
    "max_requests": (200, 500),
    "max_pages": (10, 25),
}
DEFAULT_SPEED = LIMITS["requests_per_second"][0]


@dataclass(frozen=True)
class Limits:
    requests_per_second: float = LIMITS["requests_per_second"][0]
    timeout_seconds: float = LIMITS["timeout_seconds"][0]
    max_requests: int = LIMITS["max_requests"][0]
    max_pages: int = LIMITS["max_pages"][0]

    def __post_init__(self) -> None:
        for name, (_, maximum) in LIMITS.items():
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                raise ConfigError(f"Limit '{name}' must be a number.")
            if not 0 < value <= maximum:
                raise ConfigError(f"Limit '{name}' must be above 0 and no more than {maximum}.")
            if name.startswith("max_") and not isinstance(value, int):
                raise ConfigError(f"Limit '{name}' must be a whole number.")


@dataclass(frozen=True)
class Site:
    host: str
    name: str
    url: str | None = None


@dataclass(frozen=True)
class Scope:
    path: Path
    sites: tuple[Site, ...]
    limits: Limits = field(default_factory=Limits)
    own_limits: Mapping[str, float] = field(default_factory=dict)  # only what the file itself sets

    def allows(self, host: str) -> bool:
        return any(site.host == host for site in self.sites)

    def require(self, url: Url) -> None:
        if not self.allows(url.host):
            if url.is_local:
                raise ScopeError(
                    f"Refused: {url.host} is not in the scope file ({self.path}). It is this computer under another "
                    f"name, so use localhost instead: {url.scheme}://localhost:{url.port}/"
                )
            raise NotInScopeError(
                f"Refused: {url.host} is not in the scope file ({self.path}). WAPT only contacts sites listed "
                "there. If this site is yours, add it on the dashboard's New scan page or in that file."
            )


def _table(data: object, allowed: set[str], where: str) -> dict:
    """Reject unknown settings, so a typo is an error and not a silently ignored line."""
    if not isinstance(data, dict):
        raise ConfigError(f"{where} in the scope file is not laid out correctly.")
    unknown = sorted(set(data) - allowed)
    if unknown:
        raise ConfigError(f"{where} in the scope file has an unknown setting: {unknown[0]}")
    return data


def _read(path: Path) -> str:
    try:
        return path.read_bytes().decode("utf-8")
    except FileNotFoundError:
        raise ConfigError(
            f"No scope file at {path.resolve()}. Run WAPT from the folder that has scope.toml, "
            "or point to it with --scope."
        ) from None
    except (UnicodeDecodeError, OSError) as error:
        raise ConfigError(f"The scope file {path} can't be read: {error}") from None


def load_scope(path: Path | str = DEFAULT_SCOPE_FILE) -> Scope:
    path = Path(path)
    return _parse(path, _read(path))


def _parse(path: Path, text: str) -> Scope:
    try:
        # Windows Notepad may save the file with a byte-order mark.
        data = tomllib.loads(text.removeprefix("\ufeff"))
    except tomllib.TOMLDecodeError as error:
        raise ConfigError(f"The scope file {path} can't be read: {error}") from None

    _table(data, {"sites", "limits"}, "The top level")
    raw_sites = data.get("sites", [])
    if not isinstance(raw_sites, list):
        raise ConfigError("Sites in the scope file must be written as [[sites]].")

    sites: list[Site] = []
    for number, raw in enumerate(raw_sites, start=1):
        where = f"Site {number}"
        _table(raw, {"host", "name", "url"}, where)
        if not all(isinstance(value, str) for value in raw.values()):
            raise ConfigError(f"{where} in the scope file: every setting must be text in quotes.")
        if not raw.get("host"):
            raise ConfigError(f"{where} in the scope file has no host.")
        if "*" in raw["host"]:
            raise ConfigError(f"{where}: wildcards are not allowed. List each host by name.")
        try:
            host = normalise_host(raw["host"])
            url = parse_url(raw["url"]) if "url" in raw else None
        except ScopeError as error:
            raise ConfigError(f"{where} in the scope file: {error}") from None
        if url and url.host != host:
            raise ConfigError(f"{where} in the scope file: the url is for a different host.")
        if any(site.host == host for site in sites):
            raise ConfigError(f"{where} in the scope file: {host} is listed twice.")
        sites.append(Site(host, raw.get("name") or host, str(url) if url else None))

    own = _table(data.get("limits", {}), set(LIMITS), "[limits]")
    return Scope(path, tuple(sites), Limits(**own), own)


# -- adding a site ---------------------------------------------------------------------------


def _entry(host: str, url: str) -> str:
    # A host name or address that parse_url accepted can't hold a quote, a backslash or a line break,
    # and json.dumps would escape them the same way TOML does.
    return (
        "# Added from the dashboard. WAPT looks for this site's token before every scan.\n"
        f"[[sites]]\nhost = {json.dumps(host)}\nurl = {json.dumps(url)}\n"
    )


def _save(before: Scope, text: str, sites: list[Site]) -> Scope:
    """Write the file only if it reads back as exactly the change that was meant."""
    after = _parse(before.path, text)
    if list(after.sites) != sites or after.own_limits != before.own_limits:
        raise ConfigError(f"WAPT couldn't change {before.path} safely, so it left the file alone. Edit it by hand.")
    write_text_atomic(before.path.resolve(), text)
    return after


def add_site(path: Path, address: Url) -> Site:
    """List one more site. It still has to prove who owns it before anything on it can be scanned."""
    if is_local_host(address.host):
        raise ScopeError(f"{address.host} is this computer, so it doesn't need to be added. Call it localhost when you scan it.")
    try:
        ip = ipaddress.ip_address(address.host)
    except ValueError:
        if "." not in address.host:
            raise ScopeError(
                f"{address.host} looks like a name on a private network. WAPT only scans this computer and "
                "sites that are online, such as myapp.example.com."
            ) from None
    else:
        if not ip.is_global:
            raise ScopeError(
                f"{ip} is a private network address, and WAPT doesn't scan those. "
                "Run WAPT on that computer and scan localhost instead."
            )
    scope = load_scope(path)
    listed = next((site for site in scope.sites if site.host == address.host), None)
    if listed:
        return listed
    text = _read(path)
    end = "\r\n" if "\r\n" in text else "\n"
    site = Site(address.host, address.host, address.display)
    entry = _entry(site.host, address.display).replace("\n", end)
    _save(scope, text.rstrip() + end * 2 + entry, [*scope.sites, site])
    return site


def remove_site(path: Path, host: str) -> None:
    """Take back a site the dashboard added. Entries written or changed by hand are left alone."""
    scope, text = load_scope(path), _read(path)
    site = next((site for site in scope.sites if site.host == host), None)
    if site is None:
        raise ScopeError(f"{host} isn't in the scope file.")
    end = "\r\n" if "\r\n" in text else "\n"
    entry = _entry(host, site.url or "").replace("\n", end)
    if text.count(entry) != 1:
        raise ScopeError(f"{host} was added or changed by hand, so remove it by hand too: {path.resolve()}")
    _save(scope, text.replace(end + entry, "", 1), [other for other in scope.sites if other is not site])
