"""Keeps secrets out of everything WAPT writes: results, reports, logs and error messages.

Checks mask what they find themselves. This is the second layer: every piece of text that
came from a scanned site passes through `clean` before it is stored, and every log line
passes through `RedactingFormatter`.
"""

from __future__ import annotations

import logging
import re
from functools import lru_cache

from wapt.patterns import find_keys

# Every repeat below has a limit or can only start in one place. The text comes from scanned
# sites, and an open-ended pattern could be fed something that takes minutes to search.
_ASSIGNMENT = re.compile(
    r"""(?ix)
    ( (?:password|passwd|secret|api[_-]?key|private[_-]?key|access[_-]?key|token|credential) [\w.-]{0,40} ["']? \s{0,5} [=:] \s{0,5} )
    ( "[^"\n]*" | '[^'\n]*' | [^\s"',;&]+ )
    """
)
_ON_OR_OFF = re.compile(r"(?i)[\s{(\[]*(?:true|false)[\s})\]]*")
_URL_PASSWORD = re.compile(r"(://[^\s:/@]{0,200}:)[^\s/@]{1,500}@")
_NONCE = re.compile(r"'nonce-[^']*'")
# Control characters, plus the invisible ones that can reorder or hide text on screen.
_CONTROL = re.compile("[\x00-\x08\x0b-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]")

MAX_EVIDENCE = 600


@lru_cache(maxsize=1024)  # the same address is cleaned many times in one scan
def redact(text: str) -> str:
    """Mask every key, password or token that can be recognised in the text."""
    pieces: list[str] = []
    position = 0
    for match in find_keys(text):
        pieces += [text[position : match.start], match.masked]
        position = match.end
    text = "".join(pieces) + text[position:]
    text = _URL_PASSWORD.sub(r"\1****@", text)
    return _ASSIGNMENT.sub(lambda m: m.group(0) if "****" in m.group(2) or _ON_OR_OFF.fullmatch(m.group(2)) else m.group(1) + "****", text)


def clean(text: str, limit: int = MAX_EVIDENCE) -> str:
    """Make text from a scanned site safe to store: masked, no hidden characters, not too long."""
    text = redact(text)
    text = _NONCE.sub("'nonce-...'", text)  # changes on every request, so it would break repeatability
    text = _CONTROL.sub("", text)
    return text if len(text) <= limit else text[:limit] + " [cut short]"


class RedactingFormatter(logging.Formatter):
    """Masks secrets in the finished log line, tracebacks included."""

    def format(self, record: logging.LogRecord) -> str:
        return redact(super().format(record))
