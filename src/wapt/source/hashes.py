"""Finds password checks that a project built itself on Node's crypto or Python's hashlib.

Such a check has two parts: a hash made from what was typed, and a comparison of that hash with the stored one.
Both have to be there. Making a hash is also part of signing up, and comparing is also part of checking a signature.
"""

from __future__ import annotations

import re
from bisect import bisect_left
from dataclasses import dataclass, field
from itertools import islice

from wapt.source.code import DOTTED, NAME, Code, Def, Module
from wapt.source.follow import Follower
from wapt.source.routes import Region

MAX_HASHES = 40  # followed in one piece of code
MAX_SPOTS = 20  # comparisons kept for one hash
MAX_LENGTH = 2_000  # a longer piece of code isn't one value

CALL = re.compile(rf"({DOTTED.pattern})\s{{0,9}}\(")
# Slow on purpose, so they are only used on passwords and keys. Everything else is fast, and used on all sorts of things.
_SLOW = frozenset("scrypt scryptsync scryptasync pbkdf2 pbkdf2sync pbkdf2async pbkdf2_hmac argon2 argon2sync argon2async".split())
_PROMISED = re.compile(r"promisify\s{0,9}\(\s{0,9}(?:[\w$]+\.)?(?:scrypt|pbkdf2|argon2)\s{0,9}\)")
_UPDATE = re.compile(r"\s{0,99}\.\s{0,9}update\s{0,9}\(")
_PASSWORD = re.compile(r"(?i)passw|passphrase|^(?:pass|pwd|pw)$")
_NOT_PASSWORD = re.compile(r"(?i)token|reset|link|code|secret")
_COMPARE = frozenset(("timingsafeequal", "compare_digest"))
_EQUALS = re.compile(r"\.\s{0,9}equals\s{0,9}\(")
_OPERATOR = re.compile(r"(?<![=!<>])(?:===?|!==?)(?!=)")
# Calls that hand back the hash in another form, and words that only look like calls.
_KEEPS = frozenset(
    "from buffer string str bytes bytearray uint8array concat b64encode urlsafe_b64encode b16encode hexlify promise resolve "
    "if while return await and or not in is".split()
)
_NOTHING = re.compile(r"(?i)^(?:null|undefined|none|true|false|-?\d+)?$|\.(?:length|byteLength)$")
_USED = re.compile(rf"(?<![\w$.]){NAME}(?![\w$])(?!\s*\??\.\s*(?:length|byteLength)\b)")
_ENDS = re.compile(r"[,;:]|[=!]=|\?(?!\.)|&&|\|\||\b(?:and|or|if|else)\b|\n")


@dataclass(frozen=True)
class Made:
    """One place where a hash is made from a password."""

    start: int
    opened: int  # the bracket of the call that makes it
    slow: bool


@dataclass(frozen=True)
class Compared:
    """A hash that is compared with a stored one, and the pieces of code that compare it."""

    made: Made
    spots: tuple[tuple[int, int], ...] = field(repr=False)
    names: frozenset[str] = field(repr=False)  # variables that hold the hash


class OwnHashes:
    def __init__(self, code: Code, follower: Follower):
        self.code, self.follower = code, follower
        self._gives: dict[tuple, bool | None] = {}
        self._starts: dict[str, dict[int, int]] = {}
        self._words: dict[tuple, tuple[list[int], list[str]]] = {}
        self._compared: dict[tuple, list[Compared]] = {}

    # -- making a hash --------------------------------------------------------------------

    def made(self, region: Region, steps: int = 3) -> list[Made]:
        module, found = region.module, []
        for match in CALL.finditer(module.bare, region.start, region.end):
            opened = match.end() - 1
            if opened in module.pairs and (slow := self._makes(region, match.group(1), opened, steps)) is not None:
                found.append(Made(match.start(), opened, slow))
                if len(found) == MAX_HASHES:
                    break
        return found

    def _makes(self, region: Region, dotted: str, opened: int, steps: int) -> bool | None:
        """Does this call make a hash from a password? True if it's a slow one, False if it's a fast one."""
        module = region.module
        helper = self.code.resolve(module, dotted.removeprefix("this."), (region.start, region.end))
        if helper and helper.kind == "function":
            inside = helper.module is module and helper.start <= region.start < helper.end
            return self._gives_hash(helper, steps - 1) if steps and not inside else None
        if helper:
            return True if _PROMISED.match(helper.code) else None
        words = dotted.replace("?.", ".").split(".")
        origin = module.imports.get(words[0])
        name, last = origin.name if origin and len(words) == 1 else words[-1], words[-1].lower()
        if last in _SLOW or name.lower() in _SLOW:
            return True
        closed = module.pairs[opened]
        if module.python:
            fast = words[0] == "hashlib" or (origin and origin.source == "hashlib")
            return False if fast and self._has_password(module, opened, closed) else None
        if last == "hash" and (words[0] == "crypto" or (origin and origin.source.endswith("crypto"))):
            return False if self._has_password(module, opened, closed) else None
        while last in ("createhash", "createhmac") and (update := _UPDATE.match(module.bare, closed + 1)):
            closed = module.pairs.get(update.end() - 1, -1)
            if closed < 0:
                return None
            if self._has_password(module, update.end() - 1, closed):
                return False
        return None

    @staticmethod
    def _has_password(module: Module, opened: int, closed: int) -> bool:
        names = re.findall(NAME, module.bare[opened + 1 : closed])
        return any(_PASSWORD.search(name) and not _NOT_PASSWORD.search(name) for name in names)

    def _gives_hash(self, function: Def, steps: int) -> bool | None:
        """Does this project function return a hash that it made from a password?"""
        if function.key not in self._gives:
            self._gives[function.key] = None  # in case it calls itself
            module = function.module
            region = Region(module, function.body, function.end)
            made = self.made(region, steps)
            if made and not self.compared(region, steps):
                names = self._names(region, made)
                if module.python or module.bare[function.body : function.body + 1] == "{":
                    returns = [m.end() for m in re.compile(r"\breturn\b").finditer(module.bare, region.start, region.end)]
                    spans = [(start, module.expression_end(start)) for start in returns]
                else:
                    spans = [(region.start, region.end)]
                given = {hashed for start, end in spans for hashed in self._in(region, start, end, made, names)}
                self._gives[function.key] = any(hashed.slow for hashed in given) if given else None
        return self._gives[function.key]

    # -- following it ---------------------------------------------------------------------

    @staticmethod
    def _keeps(module: Module, position: int, floor: int) -> bool:
        """Is this value still the hash, or was it handed to some other function, such as one that saves it?"""
        for opened, _ in module.calls_around(position, floor):
            word = re.search(r"([\w$]*)\s*$", module.bare[max(floor, opened - 80) : opened]).group(1)
            if word and word.lower() not in _KEEPS:
                return False
        return True

    def _in(self, region: Region, start: int, end: int, made: list[Made], names: dict[str, set[Made]], anywhere: bool = False) -> set[Made]:
        """The hashes that a piece of code gives, or with `anywhere` that it mentions."""
        if end - start > MAX_LENGTH:
            return set()
        module, key = region.module, (region.module.path, region.start, region.end)
        if key not in self._words:
            words = list(_USED.finditer(module.bare, region.start, region.end))
            self._words[key] = [word.start() for word in words], [word.group() for word in words]
        places, words = self._words[key]
        found = {one for one in made if start <= one.start < end and (anywhere or self._keeps(module, one.start, start))}
        for index in range(bisect_left(places, start), bisect_left(places, end)):
            held = names.get(words[index])
            if held and not held <= found and (anywhere or self._keeps(module, places[index], start)):
                found |= held
        return found

    def _names(self, region: Region, made: list[Made]) -> dict[str, set[Made]]:
        """The variables that hold a hash."""
        module = region.module
        names: dict[str, set[Made]] = {}
        for one in made:  # scrypt(password, salt, 64, (error, key) => ...)
            for function in module.functions_in(one.opened + 1, module.pairs[one.opened]):
                if function.params and re.fullmatch(NAME, function.params[-1]):
                    names.setdefault(function.params[-1], set()).add(one)
        assignments = self.follower._assignments(region)
        for _ in range(3):
            for bound, start, end in assignments:
                if held := self._in(region, start, end, made, names):
                    for name in bound:
                        names.setdefault(name, set()).update(held)
        return names

    # -- comparing it ---------------------------------------------------------------------

    def compared(self, region: Region, steps: int = 3) -> list[Compared]:
        key = (region.module.path, region.start, region.end, steps)
        if key not in self._compared:
            self._compared[key] = self._find_compared(region, self.made(region, steps))
        return self._compared[key]

    def _find_compared(self, region: Region, made: list[Made]) -> list[Compared]:
        if not made:
            return []
        names = self._names(region, made)
        spots: dict[Made, list[tuple[int, int]]] = {}
        for start, end, held in islice((one for one in self._comparisons(region, made, names) if one[2]), MAX_HASHES * MAX_SPOTS):
            for one in held:
                if len(places := spots.setdefault(one, [])) < MAX_SPOTS:
                    places.append((start, end))
        return [Compared(one, tuple(spots[one]), frozenset(n for n, held in names.items() if one in held)) for one in made if one in spots]

    def _comparisons(self, region: Region, made: list[Made], names: dict[str, set[Made]]):
        module = region.module
        for match in CALL.finditer(module.bare, region.start, region.end):
            opened = match.end() - 1
            if opened not in module.pairs:
                continue
            helper = self.code.resolve(module, match.group(1), (region.start, region.end))
            if self._is_same(helper) if helper else match.group(1).rpartition(".")[2].lower() in _COMPARE:
                yield opened, module.pairs[opened], self._in(region, opened + 1, module.pairs[opened], made, names, anywhere=True)
        for match in _EQUALS.finditer(module.bare, region.start, region.end):
            if match.end() - 1 in module.pairs:
                start, end = self._before(module, match.start(), region.start), module.pairs[match.end() - 1]
                yield start, end, self._in(region, start, match.start(), made, names) | self._in(region, match.end(), end, made, names)
        for match in _OPERATOR.finditer(module.bare, region.start, region.end):
            left = (self._before(module, match.start(), region.start), match.start())
            right = (match.end(), self._after(module, match.end(), region.end))
            for (a, b), (c, d) in ((left, right), (right, left)):
                if (held := self._in(region, a, b, made, names)) and not _NOTHING.search(module.code[c:d].strip()):
                    yield left[0], right[1], held

    @staticmethod
    def _is_same(function: Def) -> bool:
        """Is this the project's own way to compare two values, such as safeEqual(a, b)?"""
        if function.kind != "function" or len(function.params) != 2 or not all(re.fullmatch(NAME, name) for name in function.params):
            return False
        a, b = map(re.escape, function.params)
        code = function.module.bare[function.body : function.end]
        return bool(re.search(rf"(?<![\w$.]){a}\b[^;\n]{{0,80}}(?:[=!]==?|\^|,)[^;\n]{{0,80}}(?<![\w$.]){b}\b", code)) and bool(
            re.search(r"\^|[=!]==?|timingSafeEqual|compare_digest", code)
        )

    def _before(self, module: Module, position: int, floor: int) -> int:
        """Where the value that ends here starts."""
        if module.path not in self._starts:
            self._starts[module.path] = {closed: opened for opened, closed in module.pairs.items()}
        closes, bare, at = self._starts[module.path], module.bare, position
        while at > floor and bare[at - 1].isspace():
            at -= 1
        while at > floor:
            mark = bare[at - 1]
            if mark in ")]}" and at - 1 in closes:
                at = closes[at - 1]
            elif mark in "([{}),;\n" or (mark in "?:=" and bare[at : at + 1] != ".") or bare[at - 2 : at] in ("&&", "||"):
                break
            elif mark.isspace() and re.search(r"\b(?:return|and|or|not|if|elif|else|assert|await|case)$", bare[max(floor, at - 9) : at - 1]):
                break
            else:
                at -= 1
        return max(at, floor)

    @staticmethod
    def _after(module: Module, position: int, limit: int) -> int:
        """Where the value that starts here ends."""
        at = position
        while at < limit and module.bare[at].isspace():
            at += 1
        while at < limit:
            if module.bare[at] in ")]}" or _ENDS.match(module.bare, at):
                break
            at = module.pairs[at] + 1 if at in module.pairs else at + 1
        return min(at, limit)
