"""Decides which folder WAPT works in, so `wapt` does the same thing in every terminal window.

In this order:
  1. the current folder, if it has a scope.toml
  2. the folder in the WAPT_HOME environment variable
  3. the folder WAPT was installed from, if that is a copy of its repository
  4. a folder called WAPT in your home folder, which is made the first time
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path

from wapt import ownership, storage
from wapt.errors import ConfigError
from wapt.files import write_text_atomic
from wapt.scope import DEFAULT_SCOPE_FILE

STARTING_SCOPE = Path(__file__).parent / "starting-scope.toml"
CHECKOUT = Path(__file__).resolve().parents[2]


def find_folder() -> Path:
    if DEFAULT_SCOPE_FILE.is_file():
        return Path()
    chosen = os.environ.get("WAPT_HOME")
    if not chosen and (CHECKOUT / DEFAULT_SCOPE_FILE).is_file() and (CHECKOUT / "pyproject.toml").is_file():
        return CHECKOUT
    folder = Path(chosen).expanduser() if chosen else Path.home() / "WAPT"
    if not (folder / DEFAULT_SCOPE_FILE).exists():
        try:
            write_text_atomic(folder / DEFAULT_SCOPE_FILE, STARTING_SCOPE.read_text(encoding="utf-8"))
        except OSError as error:
            raise ConfigError(f"WAPT couldn't make its folder at {folder}: {error.strerror or error}") from None
    return folder


def fill_in(args: argparse.Namespace) -> None:
    """Fill in the paths that weren't given. Someone who names a scope file is working in the current folder."""
    folder = Path() if args.scope else find_folder()
    args.scope = args.scope or folder / DEFAULT_SCOPE_FILE
    args.scans = args.scans or folder / storage.DEFAULT_SCANS_DIR
    args.tokens = args.tokens or folder / ownership.DEFAULT_TOKEN_FILE
