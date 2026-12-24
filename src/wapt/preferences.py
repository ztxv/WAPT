"""The two settings the engine follows: which kind of scan is usual, and how fast to go.

They are kept next to the ownership tokens. The scope file still wins if it sets a lower speed.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from pathlib import Path

from wapt.errors import ConfigError
from wapt.files import write_text_atomic
from wapt.kinds import DEFAULT_KIND, KINDS
from wapt.scope import LIMITS

SLOWEST, FASTEST = 1, LIMITS["requests_per_second"][1]


@dataclass(frozen=True)
class Preferences:
    usual_scan: str = DEFAULT_KIND
    requests_per_second: int | None = None  # None: nobody chose, so the scope file or the default decides

    def __post_init__(self) -> None:
        if self.usual_scan not in KINDS:
            raise ConfigError(f"The usual scan must be one of: {', '.join(KINDS)}.")
        speed = self.requests_per_second
        if speed is not None and (type(speed) is not int or not SLOWEST <= speed <= FASTEST):
            raise ConfigError(f"The scan speed must be a whole number from {SLOWEST} to {FASTEST}.")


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
