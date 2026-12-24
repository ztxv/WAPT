"""Small file helpers shared by the engine."""

from __future__ import annotations

import os
import secrets
import time
from pathlib import Path


def write_text_atomic(path: Path, text: str) -> None:
    """Write a file so that a crash can't leave half of one behind."""
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f"{path.name}.{secrets.token_hex(4)}.tmp")
    temporary.write_text(text, encoding="utf-8", newline="")
    for attempt in range(5):
        try:
            os.replace(temporary, path)
            return
        except PermissionError:  # on Windows, another program can be reading the old file for a moment
            if attempt == 4:
                temporary.unlink(missing_ok=True)
                raise
            time.sleep(0.05)
