"""Pages the owner told WAPT never to open.

An entry is the start of an address, such as /admin. It covers that page and everything under it, on every site.
"""

from __future__ import annotations

import posixpath
import re
from collections.abc import Iterable
from urllib.parse import unquote, urlsplit

from wapt.errors import ConfigError, SkippedPageError

MOST = 100


def _plain(path: str) -> str:
    """One spelling for every way to write the same page: /Admin, //admin/ and /x/../%61dmin are all /admin."""
    for _ in range(3):  # some servers unpack an address more than once
        path = unquote(path)
    path = re.sub(r";[^/]*", "", path.replace("\\", "/"))
    return posixpath.normpath("/" + path.lstrip("/")).casefold()


def read_entry(text: str) -> str:
    """Turn what somebody typed into the start of an address: "/admin", "admin" and "https://myapp.com/admin/*" all work."""
    entry = text.strip()
    if len(entry) > 500 or re.search(r"[\x00-\x20\x7f]", entry):
        raise ConfigError("A page to skip can't have spaces in it or be longer than 500 characters.")
    first, slash, _ = entry.partition("/")
    if "://" in entry:
        entry = urlsplit(entry).path
    elif slash and re.search(r"[.:]", first):  # myapp.com/admin or localhost:3000/admin
        entry = entry[len(first) :]
    entry = re.split(r"[?#]", entry)[0].removesuffix("*").rstrip("/")
    if "*" in entry:
        raise ConfigError("Stars aren't needed. /admin covers everything under it too.")
    if _plain(entry) == "/":
        raise ConfigError("Type the part after the site's name, such as /admin. Skipping / would skip the whole site.")
    return "/" + entry.lstrip("/")


def is_skipped(path: str, entries: Iterable[str]) -> bool:
    here = _plain(path)
    return any(here == start or here.startswith(f"{start}/") for start in map(_plain, entries))


def require_not_skipped(path: str, entries: Iterable[str]) -> None:
    if is_skipped(path, entries):
        raise SkippedPageError(f"{path} is on your list of pages to skip, so WAPT doesn't open it. You can change that list in Settings.")


def not_opened(paths: Iterable[str]) -> str:
    shown = sorted(set(paths))
    more = f" and {len(shown) - 10} more" if len(shown) > 10 else ""
    return f"Not opened, because of your list of pages to skip: {', '.join(shown[:10])}{more}."
