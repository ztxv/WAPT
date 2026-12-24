"""The scope file: the only list of hosts WAPT may contact."""

from __future__ import annotations

import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from wapt.errors import ConfigError, ScopeError
from wapt.urls import Url, normalise_host, parse_url

DEFAULT_SCOPE_FILE = Path("scope.toml")

# name: (default, hard maximum). The maximums can't be raised from the scope file.
LIMITS = {
    "requests_per_second": (5, 10),
    "timeout_seconds": (10, 30),
    "max_requests": (200, 500),
    "max_pages": (10, 25),
}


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

    def allows(self, host: str) -> bool:
        return any(site.host == host for site in self.sites)

    def require(self, url: Url) -> None:
        if not self.allows(url.host):
            raise ScopeError(
                f"Refused: {url.host} is not in the scope file ({self.path}). "
                "WAPT only contacts hosts listed there. If you own this site, add it by hand."
            )


def _table(data: object, allowed: set[str], where: str) -> dict:
    """Reject unknown settings, so a typo is an error and not a silently ignored line."""
    if not isinstance(data, dict):
        raise ConfigError(f"{where} in the scope file is not laid out correctly.")
    unknown = sorted(set(data) - allowed)
    if unknown:
        raise ConfigError(f"{where} in the scope file has an unknown setting: {unknown[0]}")
    return data


def load_scope(path: Path | str = DEFAULT_SCOPE_FILE) -> Scope:
    path = Path(path)
    try:
        # utf-8-sig: Windows Notepad may save the file with a byte-order mark.
        data = tomllib.loads(path.read_text(encoding="utf-8-sig"))
    except FileNotFoundError:
        raise ConfigError(
            f"No scope file at {path.resolve()}. Run WAPT from the folder that has scope.toml, "
            "or point to it with --scope."
        ) from None
    except (tomllib.TOMLDecodeError, UnicodeDecodeError, OSError) as error:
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

    return Scope(path, tuple(sites), Limits(**_table(data.get("limits", {}), set(LIMITS), "[limits]")))
