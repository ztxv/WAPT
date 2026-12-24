"""Says how to run WAPT on this computer, so every message can show a command that works as written."""

from __future__ import annotations

import os
import shutil
import sys


WINDOWS = os.name == "nt"


def python() -> str:
    """This Python, as it has to be typed. A path with a space needs quotes, and PowerShell then needs an &."""
    path = sys.executable or "python"
    if " " not in path:
        return path
    return f'& "{path}"' if WINDOWS else f'"{path}"'


def command(arguments: str = "") -> str:
    """The full command: `wapt ...` if that works in a terminal, and the long form if it doesn't."""
    start = "wapt" if shutil.which("wapt") else f"{python()} -m wapt"
    return f"{start} {arguments}".strip()


def install(*packages: str) -> str:
    return f"{python()} -m pip install {' '.join(packages)}"
