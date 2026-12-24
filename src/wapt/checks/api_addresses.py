"""Finds the API addresses that a site's own front-end code calls.

Code rarely spells out a whole address. More often it joins one from pieces: `/api${path}`, BASE + "/notes",
or an axios client with a base address. This follows those few common shapes. It doesn't run any code.

An address is either exact, or a prefix when only its start is known. Anything that sounds like an
action (delete, send, pay) is set aside and never requested.
"""

from __future__ import annotations

import re
from bisect import bisect_left
from collections import defaultdict
from dataclasses import dataclass
from itertools import islice
from urllib.parse import urlsplit

from wapt.site import NOT_A_PAGE, looks_like_action

_NAME = r"[\w$]{1,60}"
_API_WORD = re.compile(r"/(?:api|rest|graphql|trpc|v\d)(?![\w-])")
_API_LITERAL = re.compile(r"""["'`](?=/(?:api|rest|graphql|trpc|v\d)(?![\w-]))""")
_ROOT = re.compile(r"(?:/(?:api|rest|v\d))+")  # on its own, this is where an API starts and not an address
_REQUEST = re.compile(r"(?<![\w$])(?:fetch|\$fetch|ofetch|ky|useSWR|EventSource|axios|getJSON)\(")
_METHOD = re.compile(rf"(?<![\w$])({_NAME})\.(?:get|post|put|patch|delete|request)\((?=\s{{0,20}}[\"'`])")
_FALLBACK = r"(?:[^;,(){}\"'`]{0,120}(?:\|\||\?\?)\s{0,20})?"
_CONSTANT = re.compile(rf"(?<![\w$])({_NAME})\s{{0,9}}=\s{{0,20}}{_FALLBACK}(?=[\"'`](?:/|https?://|\$\{{))")
_BASE = re.compile(rf"(?i)base_?ur[li][\"']?\s{{0,9}}[:=]\s{{0,20}}{_FALLBACK}(?=[\"'`])")
_CLIENT = re.compile(rf"(?<![\w$])({_NAME})\s{{0,9}}=\s{{0,9}}[\w$.]{{1,80}}\((?:\{{[^{{}}]{{0,300}}$|\s{{0,20}}$)")
_DEFAULTS = re.compile(rf"(?<![\w$])({_NAME})\.defaults\.$")
_SAFE_PATH = re.compile(r"[\w~.@:%/-]*")
_WORD = re.compile(rf"(?:this\.)?({_NAME})")
_DOTTED = re.compile(r"[\w$.]{1,80}")
_JOIN = re.compile(r"\s{0,20}(?:\+|\.concat\()")
_HERE = re.compile(r"(?:window\.|globalThis\.|document\.|self\.)?location\.origin$")
_NOT_FUNCTIONS = frozenset("if for while switch catch function return await fetch".split())
# Words that are harmless in a page's address but not in an address that code calls.
_ACTIONS = frozenset(
    "run start stop trigger execute generate process sync import refresh rotate invite accept reject decline publish "
    "unpublish archive restore migrate seed add join leave enable toggle claim redeem transfer refund charge upgrade "
    "downgrade broadcast notify mark submit upload void close lock unlock ban kick wipe flush drop kill deploy rebuild".split()
)
MAX_FOUND = 2_000  # of each shape in one file; far more than real code has
MAX_CALLS = 300  # calls of one helper that are followed
WINDOW = 800  # characters looked back through to find the function around a request


@dataclass(frozen=True)
class Addresses:
    exact: tuple[str, ...]
    prefixes: tuple[str, ...]  # only the start is known
    avoided: tuple[str, ...]  # sounds like an action
    elsewhere: tuple[str, ...]  # other hosts that the code calls


@dataclass(frozen=True)
class _Value:
    text: str  # the part that is known
    whole: bool  # is that all of it?
    unknown: str = ""  # the variable where the known part ends


def sounds_like_action(path: str) -> bool:
    words = re.findall(r"[A-Z]?[a-z]+|[A-Z]+", path)
    return looks_like_action(path) or any(word.lower() in _ACTIONS for word in words)


class _Script:
    """One piece of code, and the constants in it that hold an address."""

    def __init__(self, text: str, quotes: dict[str, list[int]]):
        self.text = text
        self.quotes = quotes
        self.constants: dict[str, str | None] = {}  # None if one name holds different things, as in minified code
        for match in islice(_CONSTANT.finditer(text), 10 * MAX_FOUND):
            value = self.read(match.end())
            known = value.text if value.whole else None
            name = match.group(1)
            self.constants[name] = known if self.constants.get(name, known) == known else None

    def _close(self, quote: str, start: int) -> int:
        """Where the string that starts here ends, or -1 if that's further away than any address is long."""
        places = self.quotes[quote]
        index = bisect_left(places, start)
        return places[index] if index < len(places) and places[index] - start <= 300 else -1

    def _name(self, code: str) -> str | None:
        """The value of a variable, "" for the site's own address, or None if it isn't known."""
        if _HERE.match(code):
            return ""
        match = _WORD.fullmatch(code)
        return self.constants.get(match.group(1)) if match else None

    def read(self, at: int) -> _Value:
        """Work out the text at this position: strings, templates and known names joined with +."""
        text, known = self.text, ""
        for _ in range(6):
            while text[at : at + 1].isspace():
                at += 1
            quote = text[at : at + 1]
            if quote and quote in "\"'`":
                end = self._close(quote, at + 1)
                if end < 0:
                    return _Value(known, False)
                content = text[at + 1 : end]
                if quote == "`" and "${" in content:
                    known, unknown = self._template(known, content)
                    if unknown is not None:
                        return _Value(known, False, unknown)
                else:
                    known += content
                at = end + 1
            else:
                word = _DOTTED.match(text, at)
                value = self._name(word.group()) if word else None
                if word is None or value is None:
                    return _Value(known, False, word.group().removeprefix("this.") if word else "")
                known += value
                at = word.end()
            joined = _JOIN.match(text, at)
            if not joined:
                return _Value(known, True)
            at = joined.end()
        return _Value(known, False)

    def _template(self, known: str, content: str) -> tuple[str, str | None]:
        first, *rest = content.split("${")
        known += first
        for piece in rest:
            code, closed, after = piece.partition("}")
            value = self._name(code.strip())
            if value is None or not closed:
                return known, code.strip()
            known += value + after
        return known, None

    def function_around(self, position: int, parameter: str) -> str | None:
        """The name of the nearest function before this position whose first parameter has this name."""
        if not re.fullmatch(_NAME, parameter):
            return None
        p = re.escape(parameter)
        shapes = rf"(?<![\w$])({_NAME})\s{{0,9}}(?:[:=]\s{{0,9}}(?:async\b\s{{0,9}})?(?:function\b\s{{0,9}})?)?(?:\(\s{{0,20}}{p}(?![\w$])|{p}\s{{0,9}}=>)"
        window = self.text[max(0, position - WINDOW) : position]
        names = [match.group(1) for match in re.finditer(shapes, window)]
        return next((name for name in reversed(names) if name not in _NOT_FUNCTIONS), None)


def find_addresses(texts: list[str], origin: str) -> Addresses:
    """Look through a site's pages and scripts. `origin` is the site's own address, such as https://myapp.example."""
    scripts = [_Script(text, {q: [m.start() for m in re.finditer(re.escape(q), text)] for q in "\"'`"}) for text in texts]
    exact: set[str] = set()
    prefixes: set[str] = set()
    elsewhere: set[str] = set()
    helpers: dict[tuple[str, str], int] = {}  # (function name, start of the address) -> which script it's in

    def path_of(text: str) -> str | None:
        """Turn "https://myapp.example/api/x?y=1" into "/api/x", and set other hosts aside."""
        if text.startswith(("http://", "https://")):
            try:
                parts = urlsplit(text)
            except ValueError:
                return None
            if f"{parts.scheme}://{parts.netloc}".lower() != origin.lower():
                if "." in parts.netloc:
                    elsewhere.add(f"{parts.scheme}://{parts.netloc}".lower())
                return None
            text = parts.path
        path = re.split(r"[?#]", text)[0]
        return path if path.startswith("/") and not path.startswith("//") and _SAFE_PATH.fullmatch(path) else None

    def record(value: _Value, base: str = "") -> None:
        path = path_of(base + value.text)
        if path is None:
            return
        whole = value.whole or "?" in value.text
        if not whole and not value.text.endswith("/") and not re.search(r"/[a-zA-Z]\w*$", path):
            path = path.rpartition("/")[0]  # the last part is unfinished, such as /api/note-
        path = re.sub(r"/{2,}", "/", path).rstrip("/")
        if path and not NOT_A_PAGE.search(path):
            (exact if whole and not _ROOT.fullmatch(path) else prefixes).add(path)

    def helper(index: int, position: int, value: _Value, base: str = "") -> None:
        """Remember a function that adds its first parameter to the known start of an address."""
        if value.unknown and (name := scripts[index].function_around(position, value.unknown)):
            helpers.setdefault((name, base + value.text), index)

    for index, script in enumerate(scripts):
        text = script.text
        for match in islice(_API_LITERAL.finditer(text), MAX_FOUND):
            value = script.read(match.start())
            assigned = value.whole and re.search(r"(?<![=!<>])=\s{0,20}$", text[max(0, match.start() - 30) : match.start()])
            record(_Value(value.text, False) if assigned or _BASE.search(text[max(0, match.start() - 60) : match.end()]) else value)

        bases: dict[str, str] = {}  # client name -> base address
        for match in islice(_BASE.finditer(text), MAX_FOUND):
            value = script.read(match.end())
            base = path_of(value.text)
            if not base or base == "/":
                continue
            record(_Value(value.text, False))
            before = text[max(0, match.start() - 400) : match.start()]
            owner = _DEFAULTS.search(before) or _CLIENT.search(before)
            bases[owner.group(1) if owner else ""] = base.rstrip("/")

        for match in islice(_REQUEST.finditer(text), MAX_FOUND):
            value = script.read(match.end())
            if value.text:
                record(value)
                helper(index, match.start(), value)
        for match in islice(_METHOD.finditer(text), MAX_FOUND):
            owner = match.group(1)
            base = bases.get(owner, next(iter(bases.values())) if len(bases) == 1 else None)
            value = script.read(match.end())
            if base is not None and value.text.startswith("/"):
                record(value, base)
                helper(index, match.start(), value, base)
            elif owner == "axios":
                record(value)

    followed: set[tuple[str, str]] = set()
    for _ in range(3):  # a helper can be called by another helper
        calls = defaultdict(list)
        for (name, start), index in helpers.items():
            if (name, start) not in followed:
                followed.add((name, start))
                calls[name].append((start, index))
        for name, starts in calls.items():
            pattern = re.compile(rf"(?<![\w$.]){re.escape(name)}\((?!\s{{0,20}}\{{)")
            for start, index in starts:
                # Short names mean something else in every minified file, so they are only followed in their own.
                for number, script in enumerate(scripts) if len(name) > 3 else [(index, scripts[index])]:
                    for match in islice(pattern.finditer(script.text), MAX_CALLS):
                        value = script.read(match.end())
                        if value.text:
                            if start.endswith("/") or value.text.startswith(("/", "?")):  # else it's another "d(" entirely
                                record(value, start)
                        elif value.unknown and script.text[max(0, match.start() - 9) : match.start()].split()[-1:] != ["function"]:
                            helper(number, match.start(), value, start)

    avoided = {path for path in exact | prefixes if sounds_like_action(path)}
    usable = (exact | prefixes) - avoided
    for path in avoided:
        # /api/logout is never requested, but where that API starts is known too, and asking there is harmless.
        root = _ROOT.match(path)
        if root and not any(f"{other}/".startswith(f"{root.group()}/") for other in usable):
            prefixes.add(root.group())
    return Addresses(
        tuple(sorted(exact - avoided)), tuple(sorted(prefixes - avoided)), tuple(sorted(avoided)), tuple(sorted(elsewhere))
    )
