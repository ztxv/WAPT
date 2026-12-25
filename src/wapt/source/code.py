"""Reads JavaScript, TypeScript and Python just well enough to follow a project's own functions.

This isn't a real parser. It knows strings, comments, brackets, functions, top-level names and imports, which
is enough to answer "what does the function called here do?", even when it lives in another file.
Everything works on positions in `Module.code`, which is the file with its comments blanked out.
"""

from __future__ import annotations

import posixpath
import re
from bisect import bisect_left, bisect_right
from collections.abc import Iterator
from dataclasses import dataclass, field

NAME = r"[A-Za-z_$][\w$]{0,80}"
_JS_TOKENS = re.compile(
    r"//[^\n]*|/\*[\s\S]*?(?:\*/|\Z)"
    r'|"(?:[^"\\\n]|\\.)*"|\'(?:[^\'\\\n]|\\.)*\'|`(?:[^`\\]|\\[\s\S])*(?:`|\Z)'
    r"|(?<=[(,=:\[!&|?{};>])[ \t]{0,9}/(?![/*])(?:[^/\\\n\[]|\\.|\[(?:[^\]\\\n]|\\.){0,200}\]){1,300}/[a-z]{0,8}"
)
_PY_TOKENS = re.compile(
    r"\#[^\n]*|\"\"\"[\s\S]*?(?:\"\"\"|\Z)|'''[\s\S]*?(?:'''|\Z)|\"(?:[^\"\\\n]|\\.)*\"|'(?:[^'\\\n]|\\.)*'"
)
_BRACKET = re.compile(r"[()\[\]{}]")
_CLOSES = {")": "(", "]": "[", "}": "{"}
_JS_ENDINGS = ("", ".ts", ".tsx", ".js", ".jsx", ".mts", ".mjs", ".cjs", "/index.ts", "/index.tsx", "/index.js", "/index.mjs")
_GENERIC = r"(?:<[^()]{0,300}?>\s{0,9})?"
_FUNCTION = re.compile(rf"(?<![\w$.])function\b\s{{0,9}}\*?\s{{0,9}}({NAME})\s{{0,9}}{_GENERIC}\(")
_VARIABLE = re.compile(rf"(?<![\w$.])(?:const|let|var)\s+({NAME})\s{{0,9}}(?::[^=\n]{{1,200}})?=(?![=>])\s{{0,99}}")
_MEMBER = re.compile(rf"(?m)^(?:module\.)?exports\.({NAME})\s{{0,9}}=(?![=>])\s{{0,99}}")
_METHOD = re.compile(rf"(?m)^[ \t]{{1,20}}(?:static\s+)?(?:async\s+)?({NAME})\s{{0,9}}{_GENERIC}\((?=[^\n]{{0,300}}\{{[ \t]*$)")
# login = async (req, res) => ... in a class, or authorize: async (typed) => ... in an object
_FIELD = re.compile(rf"(?m)^[ \t]{{1,40}}(?:(?:private|public|protected|static|readonly)\s+){{0,3}}({NAME})\s{{0,9}}[:=](?![=>])\s{{0,9}}(?=async\b|function\b|\(|{NAME}\s{{0,9}}=>)")
_CLASS = re.compile(rf"(?<![\w$.])class\s+({NAME})[^{{}}()]{{0,300}}\{{")
# private service = new Service(), or constructor(private service: Service): what kind of object a class holds
_HOLDS = re.compile(rf"(?<![\w$.])(?:this\.)?({NAME})\s{{0,9}}(?::\s{{0,9}}{NAME}\s{{0,9}})?=\s{{0,9}}new\s+({NAME})\s{{0,9}}\(|\b(?:private|public|protected)\s+(?:readonly\s+)?({NAME})\s{{0,9}}:\s{{0,9}}({NAME})\s{{0,9}}(?=[,)])")
_STARTS_FUNCTION = re.compile(rf"(?:async\b\s{{0,9}})?(?:function\b\s{{0,9}}\*?\s{{0,9}}(?:{NAME})?\s{{0,9}}\(|{_GENERIC}\(|({NAME})\s{{0,9}}=>)")
_ARROW = re.compile(r"\s{0,99}(?::[^=;]{0,200}?)?=>\s{0,99}")
_IMPORT = re.compile(r"""(?m)^[ \t]{0,9}import\s+(?:type\s+)?([^'"`;]{1,2000}?)\s{0,9}from\s{0,9}["']([^"'\n]{1,200})["']""")
_EXPORT_FROM = re.compile(r"""(?m)^[ \t]{0,9}export\s+(\*(?:\s+as\s+[\w$]+)?|\{[^{}]{0,2000}\})\s{0,9}from\s{0,9}["']([^"'\n]{1,200})["']""")
_REQUIRE = re.compile(rf"""(?:const|let|var)\s+({NAME}|\{{[^{{}}]{{0,2000}}\}})\s{{0,9}}=\s{{0,9}}require\(\s{{0,9}}["']([^"'\n]{{1,200}})["']\s{{0,9}}\)(?:\.({NAME}))?""")
_EXPORT_LIST = re.compile(r"(?m)^[ \t]{0,9}export\s{0,9}\{([^{}]{0,2000})\}(?!\s{0,9}from)|(?:^|(?<=[;\n]))module\.exports\s{0,9}=\s{0,9}\{([^{}]{0,2000})\}")
_EXPORT_DEFAULT = re.compile(rf"(?m)^[ \t]{{0,9}}(?:export\s+default\s+|module\.exports\s{{0,9}}=\s{{0,9}})({NAME})\s{{0,9}};?[ \t]*$")
_PY_DEF = re.compile(rf"(?m)^([ \t]*)(?:async[ \t]+)?def[ \t]+({NAME})[ \t]*\(")
_PY_CLASS = re.compile(rf"(?m)^class[ \t]+({NAME})")
_PY_VARIABLE = re.compile(rf"(?m)^({NAME})[ \t]*(?::[^=\n]{{1,200}})?=(?!=)[ \t]*")
_PY_LOCAL = re.compile(rf"(?m)^[ \t]+({NAME})[ \t]*(?::[^=\n]{{1,200}})?=(?!=)[ \t]*")
_PY_FROM = re.compile(r"(?m)^[ \t]{0,40}from[ \t]+(\.*[\w.]*)[ \t]+import[ \t]+(\([^)]{0,2000}\)|[^\n]{1,500})")
_PY_IMPORT = re.compile(r"(?m)^import[ \t]+([^\n]{1,300})")
DOTTED = re.compile(rf"(?<![\w$.]){NAME}(?:\??\.{NAME}){{0,3}}")


def spaces(text: str) -> str:
    return re.sub(r"[^\n]", " ", text)


@dataclass(frozen=True)
class Def:
    """A function, class or value that the project defines."""

    module: Module = field(repr=False, compare=False)
    name: str
    kind: str  # "function", "class" or "value"
    start: int  # where its code starts, parameters included
    end: int
    params: tuple[str, ...] = ()
    body: int = 0  # where the part after the parameters starts

    @property
    def key(self) -> tuple[str, int]:
        return self.module.path, self.start

    @property
    def code(self) -> str:
        return self.module.code[self.start : self.end]


@dataclass(frozen=True)
class Imported:
    source: str
    name: str  # "*" for the whole file, "default", or a name


class Module:
    def __init__(self, path: str, text: str):
        self.path = path
        self.python = path.endswith(".py")
        tokens = _PY_TOKENS if self.python else _JS_TOKENS
        comment = "#" if self.python else ("//", "/*")
        self.code = tokens.sub(lambda m: spaces(m.group()) if m.group().startswith(comment) else m.group(), text)
        # The same text with strings blanked out too, so brackets and names inside them don't count.
        self.bare = tokens.sub(lambda m: spaces(m.group()), text)
        self.pairs: dict[int, int] = {}
        self.opens: list[int] = []
        self._outer: list[tuple[int, int]] = []  # brackets that aren't inside other brackets
        stack: list[int] = []
        for match in _BRACKET.finditer(self.bare):
            if match.group() not in _CLOSES:
                stack.append(match.start())
            elif stack and self.bare[stack[-1]] == _CLOSES[match.group()]:
                start = stack.pop()
                self.pairs[start] = match.start()
                if not stack:
                    self._outer.append((start, match.start()))
        self.opens = sorted(self.pairs)
        self._breaks = [match.start() for match in re.finditer("\n", text)]
        self.imports: dict[str, Imported] = {}
        self.exports: dict[str, str] = {}  # exported name -> name in this file
        self.passed_on: list[tuple[str, Imported]] = []  # export ... from "elsewhere"; the name is "*" for everything
        self.definitions: dict[str, Def] = {}
        self.holds: dict[str, str] = {}  # name -> the class it's an object of
        self._inner: dict[str, Def] = {}  # functions inside other code, used if nothing else has the name
        self._locals: dict[str, list[tuple[int, int, int]]] | None = None  # read when first needed
        self._found: dict[tuple, Def | None] = {}  # what `local` answered before
        (self._read_python if self.python else self._read_js)()

    def line(self, position: int) -> int:
        return bisect_left(self._breaks, position) + 1

    def at_top(self, position: int) -> bool:
        index = bisect_right(self._outer, (position, len(self.code))) - 1
        return index < 0 or self._outer[index][1] < position

    def find(self, name: str) -> Def | None:
        return self.definitions.get(name) or self._inner.get(name)

    def _read_locals(self) -> dict[str, list[tuple[int, int, int]]]:
        """Variables inside functions, as name -> (where it's written, where the part that can use it starts and ends)."""
        if self.python:
            blocks = []
            for match in _PY_DEF.finditer(self.bare):
                if match.end() - 1 in self.pairs:
                    closed = self.pairs[match.end() - 1]
                    blocks.append((closed, self.block_end(closed, len(match.group(1).expandtabs()))))
        else:
            blocks = [(opened, self.pairs[opened]) for opened in self.opens]
        found: dict[str, list[tuple[int, int, int]]] = {}
        blocks.sort()
        inside, at = [], 0  # the blocks around the current place, and how many blocks were looked at
        for match in (_PY_LOCAL if self.python else _VARIABLE).finditer(self.bare):
            while at < len(blocks) and blocks[at][0] < match.start():
                while inside and inside[-1][1] <= blocks[at][0]:
                    inside.pop()
                inside.append(blocks[at])
                at += 1
            while inside and inside[-1][1] <= match.start():
                inside.pop()
            # A Python line inside brackets is an argument, and a JavaScript variable can only be inside curly ones.
            if inside and not (not self.at_top(match.start()) if self.python else self.bare[inside[-1][0]] != "{"):
                found.setdefault(match.group(1), []).append((match.end(), *inside[-1]))
        return found

    def local(self, name: str, region: tuple[int, int]) -> Def | None:
        """A variable of the function around some code, such as `const signedIn = requireUser(db)` above the routes.

        The nearest one counts. One that is made inside the code itself is part of that code, so it isn't looked up.
        """
        if (name, region) not in self._found:
            self._found[name, region] = self._find_local(name, *region)
        return self._found[name, region]

    def _find_local(self, name: str, start: int, end: int) -> Def | None:
        if self._locals is None:
            self._locals = self._read_locals()
        around = [found for found in self._locals.get(name, ()) if found[1] < start <= found[2]]
        if not around or any(start <= position < end for position, _, _ in self._locals[name]):
            return None
        nearest = max(opened for _, opened, _ in around)
        same = [position for position, opened, _ in around if opened == nearest]
        position = self.value_after(max([p for p in same if p <= start] or same))
        return self.function_at(position, name) or Def(self, name, "value", position, self.expression_end(position))

    # -- brackets and expressions ---------------------------------------------------------

    def pieces(self, start: int, end: int) -> list[tuple[int, int]]:
        """Split at the commas between start and end, leaving commas inside brackets alone."""
        found, piece, at = [], start, start
        stops = re.compile(r"[,()\[\]{}]")
        while (match := stops.search(self.bare, at, end)) is not None:
            if match.group() == ",":
                found.append((piece, match.start()))
                piece = match.end()
            at = max(match.end(), self.pairs.get(match.start(), 0) + 1)
        return [(a, b) for a, b in [*found, (piece, end)] if self.code[a:b].strip()]

    def calls_around(self, start: int, floor: int) -> Iterator[tuple[int, int]]:
        """Each call that `start` is an argument of, innermost first, as (its bracket, which argument)."""
        for index in range(bisect_left(self.opens, start) - 1, max(-1, bisect_left(self.opens, floor) - 1), -1):
            opened = self.opens[index]
            if self.pairs[opened] <= start:
                continue
            if self.bare[opened] == "{" and re.search(r"(?:=>|\)|\belse|\btry|\bdo)\s{0,99}$|\)\s{0,9}:[^{};=]{0,200}$", self.bare[max(floor, opened - 220) : opened]):
                return  # the edge of a function or block: calls outside it don't receive this value
            if self.bare[opened] != "(":
                continue
            before = self.bare[opened + 1 : start]
            if "=>" in before or "function" in before:
                arguments = self.pieces(opened + 1, self.pairs[opened])
                inside = next((self.bare[a:start] for a, b in arguments if a <= start < b), "")
                if "=>" in inside or "function" in inside:
                    return
            yield opened, sum(1 for _, b in self.pieces(opened + 1, self.pairs[opened]) if b <= start)

    def expression_end(self, start: int) -> int:
        """Where the value that starts here ends."""
        stops = re.compile(r"[;,\n()\[\]{}]")
        at, limit = start, len(self.bare)
        while (match := stops.search(self.bare, at)) is not None:
            place, mark = match.start(), match.group()
            if mark in "([{":
                at = self.pairs.get(place, limit) + 1
            elif mark != "\n":
                return place
            else:
                before = self.bare[max(start, place - 200) : place].rstrip()
                after = self.bare[place : place + 200].lstrip()
                if before and not before.endswith(("=", "+", "&", "|", "?", ":", ">", "(", ".")) and not after.startswith((".", "?", ":", "+", "&", "|")):
                    return place
                at = place + 1
        return limit

    # -- functions ------------------------------------------------------------------------

    def _parameters(self, opened: int) -> tuple[str, ...]:
        names = []
        for start, end in self.pieces(opened + 1, self.pairs[opened]):
            text = self.code[start:end].strip().lstrip("*.")
            match = re.match(NAME, text)
            names.append(match.group() if match and not text.startswith(("{", "[")) else text)
        return tuple(names)

    def function_at(self, start: int, name: str = "") -> Def | None:
        """The function written at this position, if there is one."""
        match = _STARTS_FUNCTION.match(self.code, start)
        if not match:
            return None
        if match.group(1):  # x => ...
            params, after = (match.group(1),), match.end()
        else:
            opened = match.end() - 1
            if opened not in self.pairs:
                return None
            params, after = self._parameters(opened), self.pairs[opened] + 1
            arrow = _ARROW.match(self.bare, after)
            if arrow:
                after = arrow.end()
            elif "function" not in match.group():
                return None
            else:
                after = self._block(after)
        while self.bare[after : after + 1].isspace():
            after += 1
        end = self.pairs.get(after, len(self.code)) + 1 if self.bare[after : after + 1] == "{" else self.expression_end(after)
        return Def(self, name, "function", start, end, params, after)

    def _block(self, after: int) -> int:
        """Where a function's body starts, stepping over a return type such as Promise<{ id: string }>."""
        limit = after + 400
        while (opened := self.bare.find("{", after, limit)) >= 0:
            closed = self.pairs.get(opened, -1)
            if closed < 0 or self.bare[closed + 1 : closed + 40].lstrip()[:1] not in (">", "|", "[", "{"):
                return opened
            after = closed + 1
        return after

    def functions_in(self, start: int, end: int) -> list[Def]:
        """The functions written directly inside a value or an argument, such as asyncHandler(async (req) => ...)."""
        found, at = [], start
        while at < end:
            match = _STARTS_FUNCTION.search(self.code, at, end)
            if not match:
                break
            function = self.function_at(match.start()) if self.bare[match.start()] == self.code[match.start()] else None
            if function:
                found.append(function)
                at = max(function.end, match.start() + 1)
            else:
                at = match.start() + max(1, len(match.group()) - 1 if "(" in match.group()[:-1] else len(match.group()))
        return found

    def _define(self, name: str, position: int, definition: Def) -> None:
        if self.at_top(position):
            self.definitions.setdefault(name, definition)
        elif definition.kind == "function":
            self._inner.setdefault(name, definition)

    def value_after(self, equals: int) -> int:
        """Where the value after an equals sign starts. Blanked-out strings look like spaces, so this reads the real code."""
        start = self.bare.rfind("=", 0, equals) + 1
        while self.code[start : start + 1].isspace():
            start += 1
        return start

    def _value(self, name: str, position: int, start: int) -> None:
        function = self.function_at(start, name)
        self._define(name, position, function or Def(self, name, "value", start, self.expression_end(start)))

    def _names(self, text: str) -> Iterator[tuple[str, str]]:
        for piece in text.strip(" {}()\n\t").split(","):
            words = re.findall(r"[\w$]+", re.sub(r"\btype\s+(?=[\w$])", "", piece))
            if words:
                yield words[0], words[-1]

    def _read_js(self) -> None:
        # Files with very many names are generated or packed, not written by hand, so there are limits.
        for match in _FUNCTION.finditer(self.bare):
            opened = match.end() - 1
            if opened in self.pairs:
                body = self._block(self.pairs[opened] + 1)
                end = self.pairs.get(body, len(self.code)) + 1
                self._define(match.group(1), match.start(), Def(self, match.group(1), "function", match.start(), end, self._parameters(opened), body))
        for match in [*_VARIABLE.finditer(self.bare), *_MEMBER.finditer(self.bare)]:
            self._value(match.group(1), match.start(), self.value_after(match.end()))
        for match in _METHOD.finditer(self.bare):
            opened = match.end() - 1
            if opened in self.pairs and match.group(1) not in ("if", "for", "while", "switch", "catch", "function"):
                body = self._block(self.pairs[opened] + 1)
                if self.bare[self.pairs[opened] + 1 : body].strip()[:1] not in ("", ":") or "=>" in self.bare[opened : self.pairs[opened]]:
                    continue  # an ordinary call that has a function as its argument
                end = self.pairs.get(body, len(self.code)) + 1
                self._inner.setdefault(match.group(1), Def(self, match.group(1), "function", match.start(1), end, self._parameters(opened), body))

        for match in _FIELD.finditer(self.bare):
            if function := self.function_at(match.end(), match.group(1)):
                self._inner.setdefault(match.group(1), function)
        for match in _CLASS.finditer(self.bare):
            opened = match.end() - 1
            if opened in self.pairs:
                self._define(match.group(1), match.start(), Def(self, match.group(1), "class", match.start(), self.pairs[opened] + 1))
        for match in _HOLDS.finditer(self.bare):
            self.holds.setdefault(match.group(1) or match.group(3), match.group(2) or match.group(4))

        for match in _IMPORT.finditer(self.code):
            names, source = match.groups()
            braces = re.search(r"\{([^{}]*)\}", names)
            for name, local in self._names(braces.group(1)) if braces else ():
                self.imports[local] = Imported(source, name)
            rest = re.sub(r"\{[^{}]*\}", "", names)
            if whole := re.search(rf"\*\s+as\s+({NAME})", rest):
                self.imports[whole.group(1)] = Imported(source, "*")
            elif first := re.match(rf"\s*({NAME})", rest):
                self.imports[first.group(1)] = Imported(source, "default")
        for match in _REQUIRE.finditer(self.code):
            names, source, member = match.groups()
            self.definitions.pop(names, None)
            if names.startswith("{"):
                for name, local in self._names(names):
                    self.imports[local] = Imported(source, name)
            else:
                self.imports[names] = Imported(source, member or "*")
        for match in _EXPORT_FROM.finditer(self.code):
            names, source = match.groups()
            if names.startswith("*"):
                self.passed_on.append((names.split()[-1], Imported(source, "*")))
            else:
                self.passed_on += [(local, Imported(source, name)) for name, local in self._names(names)]
        for match in _EXPORT_LIST.finditer(self.code):
            text = match.group(1) or match.group(2) or ""
            for first, last in self._names(text):
                self.exports[last if match.group(1) else first] = first if match.group(1) else last
        if match := _EXPORT_DEFAULT.search(self.code):
            self.exports["default"] = match.group(1)
        elif match := re.search(rf"export\s+default\s+(?:async\s+)?function\s{{0,9}}({NAME})", self.bare):
            self.exports["default"] = match.group(1)
        elif match := re.search(r"(?m)^[ \t]*(?:export\s+default\s+|module\.exports\s{0,9}=\s{0,9})", self.bare):
            self._value("default", match.start(), match.end())

    def _read_python(self) -> None:
        for match in _PY_DEF.finditer(self.bare):
            opened = match.end() - 1
            if opened not in self.pairs:
                continue
            closed = self.pairs[opened]
            end = self.block_end(closed, len(match.group(1).expandtabs()))
            names = tuple(p for p in self._parameters(opened) if p not in ("self", "cls"))
            place = match.start() + len(match.group(1))
            definition = Def(self, match.group(2), "function", place, end, names, closed + 1)
            (self._inner if match.group(1) else self.definitions).setdefault(match.group(2), definition)
        for match in _PY_CLASS.finditer(self.bare):
            self.definitions.setdefault(match.group(1), Def(self, match.group(1), "class", match.start(), self.block_end(match.end(), 0)))
        for match in _PY_VARIABLE.finditer(self.bare):
            if self.at_top(match.start()):
                start = self.value_after(match.end())
                self.definitions.setdefault(match.group(1), Def(self, match.group(1), "value", start, self.expression_end(start)))
        for match in _PY_FROM.finditer(self.code):
            for name, local in self._names(match.group(2)):
                self.imports.setdefault(local, Imported(match.group(1), name))
        for match in _PY_IMPORT.finditer(self.code):
            for piece in match.group(1).split(","):
                words = piece.split()
                if words:
                    self.imports.setdefault(words[-1], Imported(words[0], "*"))

    def block_end(self, after: int, indent: int) -> int:
        """Where an indented Python block ends: at the next line that isn't further in than its first line."""
        for match in re.compile(r"\n([ \t]*)(?=[^\s#])").finditer(self.bare, after):
            if len(match.group(1).expandtabs()) <= indent and self.at_top(match.end()):
                return match.start() + 1
        return len(self.code)


class Code:
    """Every module in the project, read when it's first needed."""

    def __init__(self, files: dict[str, str], endings: frozenset[str]):
        self._files = {path: text for path, text in files.items() if posixpath.splitext(path)[1].lower() in endings}
        self._modules: dict[str, Module] = {}

    @property
    def paths(self) -> list[str]:
        return list(self._files)

    def module(self, path: str) -> Module:
        if path not in self._modules:
            self._modules[path] = Module(path, self._files[path])
        return self._modules[path]

    def _locate(self, source: str, importer: str) -> Module | None:
        """Find the project file that an import means. Packages aren't in the project, so they give None."""
        folder = posixpath.dirname(importer)
        parents = [folder]
        while parents[-1]:
            parents.append(posixpath.dirname(parents[-1]))
        if importer.endswith(".py"):
            dots = len(source) - len(source.lstrip("."))
            inside = source.lstrip(".").replace(".", "/")
            if dots:
                parents = parents[dots - 1 : dots]
            options = [posixpath.join(parent, inside + end) for parent in parents for end in (".py", "/__init__.py")]
        else:
            if source.startswith("."):
                bases = [posixpath.normpath(posixpath.join(folder, source))]
            elif alias := re.match(r"(?:@|~|#|\$lib)/(.+)|#(\w.*)", source):  # the usual shortcuts for "from the top of the app"
                inside = alias.group(1) or alias.group(2)
                bases = [posixpath.join(parent, extra, inside) for parent in parents for extra in ("", "src", "app")]
            else:
                return None
            stems = [stem for base in bases for stem in (base, re.sub(r"\.[cm]?jsx?$", "", base))]
            options = [stem + ending for stem in stems for ending in _JS_ENDINGS]
        return next((self.module(path) for path in options if path in self._files), None)

    def _exported(self, module: Module, name: str, steps: int) -> Def | None:
        if steps <= 0:
            return None
        local = module.exports.get(name, name)
        if found := module.definitions.get(local) or (self._through(module, local, steps) if local in module.imports else None):
            return found
        for as_name, origin in module.passed_on:
            if as_name in (name, "*"):
                target = self._locate(origin.source, module.path)
                wanted = name if as_name == "*" else origin.name
                if target and (found := self._exported(target, wanted, steps - 1)):
                    return found
        return module.find(local)

    def _through(self, module: Module, name: str, steps: int = 4) -> Def | None:
        origin = module.imports[name]
        if module.python and origin.name != "*":
            # "from app import deps" can mean the name deps in app/__init__.py, or the file app/deps.py.
            target = self._locate(origin.source, module.path) if origin.source.strip(".") or not origin.source else None
            return self._exported(target, origin.name, steps - 1) if target else None
        target = self._locate(origin.source, module.path)
        # require() gives the whole file, which is also how its main export is used.
        wanted = "default" if origin.name == "*" else origin.name
        return self._exported(target, wanted, steps - 1) if target else None

    def namespace(self, module: Module, name: str) -> Module | None:
        """The file that a name stands for, as in `import * as input from "./input.js"`."""
        origin = module.imports.get(name)
        if origin is None:
            return None
        if module.python and origin.name != "*":
            joined = origin.source + ("" if origin.source.endswith(".") or not origin.source else ".") + origin.name
            return self._locate(joined, module.path)
        return self._locate(origin.source, module.path)

    def resolve(self, module: Module, dotted: str, region: tuple[int, int] | None = None) -> Def | None:
        """Find what a name means, following imports. None if the project doesn't define it.

        With the start and end of the code that uses the name, variables of the function around it count too.
        """
        first, *rest = dotted.replace("?.", ".").split(".")
        if region and not rest and (found := module.local(first, region)):
            return found
        if not rest:
            return module.find(first) or (self._through(module, first) if first in module.imports else None)
        if target := self.namespace(module, first):
            if found := self._exported(target, rest[0], 4):
                return found
        owner = module.find(first) if first in module.definitions else self._through(module, first) if first in module.imports else None
        kind = module.holds.get(first) or (owner.module.holds.get(owner.name) if owner else None)
        if kind and (made := self.resolve(owner.module if owner and first not in module.holds else module, kind)) and made.kind == "class":
            owner = made
        if owner and owner.kind != "function":  # an object or class with functions in it
            inner = owner.module._inner.get(rest[0])
            return inner if inner and owner.start <= inner.start < owner.end else None
        return None
