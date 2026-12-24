"""Reads the settings passed to a call, such as res.cookie(name, value, { httpOnly: true, ...shared })."""

from __future__ import annotations

import re
from collections.abc import Iterator

from wapt.source.code import DOTTED, NAME, Code, Module

_KEY = re.compile(rf"""\s*(?:({NAME})|["']([^"'\n]{{1,80}})["'])\s*(?::(?!:)|=(?!=)|$)""")
_WORD = re.compile(NAME)


class Settings(dict):
    """The settings that could be read, as text. `unknown` is True if some of them come from elsewhere."""

    unknown = False

    def add(self, other: Settings) -> None:
        self.update(other)
        self.unknown = self.unknown or other.unknown

    def off(self, *names: str) -> bool:
        """True if a setting is missing or plainly turned off."""
        value = next((self[name] for name in names if name in self), "false")
        return bool(re.fullmatch(r"""(?i)(?:false|none|null|undefined|0|["'](?:none)?["'])""", value.strip()))


class Reader:
    def __init__(self, code: Code):
        self.code = code

    def local(self, module: Module, name: str, before: int) -> tuple[Module, int, int] | None:
        """Where a name's value is written: the nearest one above, or the project's definition of it."""
        nearest = None
        for match in re.finditer(rf"(?<![\w$.]){re.escape(name)}[ \t]*(?::[^=\n(){{}}]{{1,80}})?=(?![=>])\s*", module.bare[:before]):
            line = module.bare[module.bare.rfind("\n", 0, match.start()) + 1 : match.start()]
            if re.search(r"(?:^|[;{}])[ \t]*(?:(?:export\s+)?(?:const|let|var)\s+)?$", line):
                nearest = module.value_after(match.end())
        if nearest is not None:
            return module, nearest, module.expression_end(nearest)
        definition = self.code.resolve(module, name)
        return (definition.module, definition.start, definition.end) if definition else None

    def text(self, module: Module, start: int, end: int) -> str:
        """The text behind a name or a plain string. Other code comes back as it's written."""
        for _ in range(3):
            written = module.code[start:end].strip()
            if not re.fullmatch(DOTTED, written) or not (found := self.local(module, written, start)):
                return written
            module, start, end = found
        return module.code[start:end].strip()

    def object(self, module: Module, start: int, end: int, steps: int = 4) -> Settings:
        """The settings in { ... }, in a name for one, or in a function that returns one."""
        result = Settings()
        while start < end and (module.bare[start].isspace() or module.bare[start] == "("):
            start += 1
        written = module.bare[start:end].strip().rstrip(")").strip() if module.bare[start : start + 1] != "{" else "{"
        if written == "{":
            closed = module.pairs.get(start)
            if closed is None:
                result.unknown = True
                return result
            for a, b in module.pieces(start + 1, closed):
                self._piece(result, module, a, b, steps)
            return result
        if steps and module.python and (made := re.match(r"dict\s*\(", module.bare[start:end])):
            opened = start + made.end() - 1
            for a, b in module.pieces(opened + 1, module.pairs.get(opened, opened + 1)):
                self._piece(result, module, a, b, steps)
            return result
        name = re.match(rf"({DOTTED.pattern})\s*(?:\(\s*\))?\s*(?:as\s+\w+|satisfies\s+\w+)?$", written)
        if steps and name and (found := self.local(module, name.group(1), start)):
            owner, first, last = found
            function = owner.function_at(first) if not owner.python else None
            if function or owner.bare.startswith("function", first) or owner.python and owner.bare.startswith("def ", first):
                returned = re.compile(r"\breturn\s*(?=\{)|=>\s*\(\s*(?=\{)").search(owner.bare, first, last)
                if not returned:
                    result.unknown = True
                    return result
                first = returned.end()
            return self.object(owner, first, last, steps - 1)
        result.unknown = True
        return result

    def _piece(self, result: Settings, module: Module, start: int, end: int, steps: int) -> None:
        spread = re.match(r"\s*(?:\.\.\.|\*\*)\s*", module.bare[start:end])
        if spread:
            result.add(self.object(module, start + spread.end(), end, steps - 1) if steps else Settings())
            return
        key = _KEY.match(module.code[start:end])
        if key:
            value = module.code[start + key.end() : end].strip()
            result[key.group(1) or key.group(2)] = value or key.group(1) or ""

    def keywords(self, module: Module, opened: int) -> tuple[Settings, list[tuple[int, int]]]:
        """Python's name=value arguments, and the ones without a name."""
        result, others = Settings(), []
        for start, end in module.pieces(opened + 1, module.pairs.get(opened, opened + 1)):
            if re.match(r"\s*\*\*", module.bare[start:end]) or re.match(rf"\s*{NAME}\s*=(?!=)", module.bare[start:end]):
                self._piece(result, module, start, end, 4)
            else:
                others.append((start, end))
        return result, others


def ifs(module: Module, start: int, end: int) -> Iterator[tuple[int, int, int, int]]:
    """Each `if` in some code, as (condition start, condition end, body start, body end)."""
    if not module.python:
        for match in re.compile(r"(?<![\w$.])if\s{0,9}\(").finditer(module.bare, start, end):
            opened = match.end() - 1
            closed = module.pairs.get(opened)
            if closed is None:
                continue
            body = closed + 1
            while module.bare[body : body + 1].isspace():
                body += 1
            last = module.pairs.get(body, end) if module.bare[body : body + 1] == "{" else module.expression_end(body)
            yield opened + 1, closed, body, last
        return
    stops = re.compile(r"[:(\[{]")
    for match in re.compile(r"(?m)^([ \t]*)(?:el)?if\b").finditer(module.bare, start, end):
        at = match.end()
        while (stop := stops.search(module.bare, at, end)) and stop.group() != ":":
            at = module.pairs.get(stop.start(), stop.start()) + 1
        if stop:
            yield match.end(), stop.start(), stop.end(), module.block_end(stop.end(), len(match.group(1).expandtabs()))
