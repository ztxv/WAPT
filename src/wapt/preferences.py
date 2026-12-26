"""The settings the engine follows: the usual scan, its speed, what to check and which pages to leave alone.

They are kept next to the ownership tokens. The scope file still wins if it sets a lower speed.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from pathlib import Path

from wapt.errors import ConfigError
from wapt.files import write_text_atomic
from wapt.kinds import DEFAULT_KIND, KINDS
from wapt.scope import LIMITS
from wapt.skip import MOST, read_entry

SLOWEST, FASTEST = 1, LIMITS["requests_per_second"][1]


@dataclass(frozen=True)
class Preferences:
    usual_scan: str = DEFAULT_KIND
    requests_per_second: int | None = None  # None: nobody chose, so the scope file or the default decides
    checks: dict[str, bool] = field(default_factory=dict)  # only the checks somebody turned on or off
    skip_pages: tuple[str, ...] = ()
    outside_lookups: bool = False  # ask public services about a site's domain

    def __post_init__(self) -> None:
        if self.usual_scan not in KINDS:
            raise ConfigError(f"The usual scan must be one of: {', '.join(KINDS)}.")
        speed = self.requests_per_second
        if speed is not None and (type(speed) is not int or not SLOWEST <= speed <= FASTEST):
            raise ConfigError(f"The scan speed must be a whole number from {SLOWEST} to {FASTEST}.")
        if not isinstance(self.checks, dict) or not all(type(on) is bool for on in self.checks.values()):
            raise ConfigError("Each check must be on or off.")
        if type(self.outside_lookups) is not bool:
            raise ConfigError("Outside lookups must be on or off.")
        if not isinstance(self.skip_pages, (list, tuple)) or not all(isinstance(page, str) for page in self.skip_pages):
            raise ConfigError("The pages to skip must be a list of addresses.")
        if len(self.skip_pages) > MOST:
            raise ConfigError(f"The list of pages to skip can't be longer than {MOST}.")
        object.__setattr__(self, "skip_pages", tuple(dict.fromkeys(map(read_entry, self.skip_pages))))


def load_preferences(path: Path) -> Preferences:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return Preferences(**data)
    except FileNotFoundError:
        return Preferences()
    except (OSError, ValueError, TypeError):
        raise ConfigError(f"The settings file {path} is damaged. Delete it to go back to the usual settings.") from None


def save_preferences(path: Path, preferences: Preferences) -> None:
    write_text_atomic(path, json.dumps(asdict(preferences), indent=2) + "\n")
