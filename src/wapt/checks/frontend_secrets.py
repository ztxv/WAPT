"""API keys in pages and scripts.

WAPT recognises keys by their format only. It never sends a key anywhere to see if it works.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass, field

from wapt.checks import Context
from wapt.models import Outcome
from wapt.patterns import PUBLIC, RESTRICT, SECRET, TEST_SECRET, KeyKind, find_keys, mask_value

RULES = {SECRET: "SECRETS-001", TEST_SECRET: "SECRETS-002", RESTRICT: "SECRETS-003", "unknown": "SECRETS-004"}
UNKNOWN = KeyKind("Unknown key", "unknown", re.compile("(?!)"))

_NAME_BEFORE = re.compile(r"""([\w$-]{1,60})["']?\s{0,3}[:=]\s{0,3}["'`]?$""")
_NAMED_VALUE = re.compile(
    r"""(?ix)
    (?<![\w$-]) ( [\w$-]{0,40}? (?:secret|passw(?:or)?d|private_?key|api_?key|access_?key|(?:access|auth|api|bearer)_?token) [\w$-]{0,20} )
    ["']? \s{0,3} [:=] \s{0,3} (["'`]) ( [A-Za-z0-9+/_=.-]{20,200} ) \2
    """
)
_PUBLIC_NAME = re.compile(r"(?i)public|publishable|anon|site_?key|csrf|xsrf")


def looks_random(value: str) -> bool:
    """Tell a generated key from ordinary text such as 'forgot-password-page-title-2'."""
    digits = sum(c.isdigit() for c in value)
    if re.fullmatch(r"[0-9a-f]{32,}|[0-9A-F]{32,}", value):
        return digits > 4
    if digits < 2 or not re.search("[a-z]", value) or not re.search("[A-Z]", value) or value.count("/") > 2:
        return False
    entropy = -sum(n / len(value) * math.log2(n / len(value)) for n in Counter(value).values())
    return entropy > 3.7


@dataclass
class _Seen:
    kind: KeyKind
    masked: str
    name: str
    places: list[str] = field(default_factory=list)


def _keys_in(text: str) -> list[tuple[str, KeyKind, str, str, int]]:
    """Return (value, kind, masked, name in the code, position) for each key in some code."""
    found, taken = [], []
    for match in find_keys(text):
        before = _NAME_BEFORE.search(text[max(0, match.start - 80) : match.start])
        found.append((match.value, match.kind, match.masked, before.group(1) if before else "", match.start))
        taken.append(range(match.start, match.end))
    for match in _NAMED_VALUE.finditer(text):
        name, value, position = match.group(1), match.group(3), match.start(3)
        if any(position in span for span in taken) or _PUBLIC_NAME.search(name) or not looks_random(value):
            continue
        found.append((value, UNKNOWN, mask_value(value), name, position))
    return found


def run(context: Context) -> Outcome:
    site = context.site
    outcome = Outcome(
        problems=site.page_problems + site.script_problems, gaps=site.page_gaps + site.script_gaps
    )
    outcome.looked(*(page.url.path for page in site.good_pages), *(script.url.path for script in site.scripts))
    seen: dict[str, _Seen] = {}  # full key values stay in this dictionary and are never stored
    for response in [page.response for page in site.pages] + site.scripts:
        text = response.text
        for value, kind, masked, name, position in _keys_in(text):
            entry = seen.setdefault(value, _Seen(kind, masked, name))
            place = f"{response.url.display} (line {text.count(chr(10), 0, position) + 1})"
            if place not in entry.places:
                entry.places.append(place)

    for entry in seen.values():
        if entry.kind.exposure == PUBLIC:
            outcome.note(f"{entry.kind.label} found ({entry.masked}). It's meant to be public, so this is fine.")
            continue
        evidence = [("Kind of key", entry.kind.label), ("Key (masked)", entry.masked)]
        if entry.name:
            evidence.append(("Name in the code", entry.name))
        shown = entry.places[:10] + ([f"and {len(entry.places) - 10} more"] if len(entry.places) > 10 else [])
        evidence.append(("Found in", "\n".join(shown)))
        outcome.add(
            context.rules[RULES[entry.kind.exposure]],
            entry.places[0].rsplit(" (line", 1)[0],
            *evidence,
            about=f"{entry.name} {entry.masked}".strip(),
            subject={RESTRICT: "", "unknown": entry.name}.get(entry.kind.exposure, entry.kind.label),
        )
    return outcome
