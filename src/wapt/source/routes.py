"""Finds API routes, and the code that runs before them.

It knows Next.js route files, Express-style calls (Express, Fastify, Hono), Flask and FastAPI. A route's login
check is often not in the route itself but where its router is added to the app, so that is followed too.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass, field

from wapt.source.code import DOTTED, NAME, Code, Def, Module

METHODS = "get|post|put|patch|delete"
_NEXT_APP = re.compile(r"(?:^|/)app/(.*?)/?route\.(?:js|ts|mjs)$")
_NEXT_PAGES = re.compile(r"(?:^|/)pages/(api/.*)\.(?:js|ts|jsx|tsx)$")
_NEXT_EXPORT = re.compile(rf"(?m)^export\s+(?:(?:async\s+)?function\s+|(?:const|let|var)\s+)({METHODS.upper()})\b")
_NEXT_GROUP = re.compile(r"\([^/()]*\)/|@[^/]+/")  # folders that don't show in the address
_JS_ROUTE = re.compile(rf"""(?<![\w$.])({NAME})\s{{0,9}}\.\s{{0,9}}({METHODS})\(\s{{0,99}}["'`](/[^"'`\n]{{0,200}})["'`]\s{{0,9}},""")
_JS_CHAIN = re.compile(rf"""(?<![\w$.])({NAME})\s{{0,9}}\.\s{{0,9}}route\(\s{{0,99}}["'`](/[^"'`\n]{{0,200}})["'`]\s{{0,9}}\)""")
_CHAINED = re.compile(rf"\s{{0,99}}\.\s{{0,9}}({METHODS})\(")
_JS_APP = re.compile(r"(?i)app|router|server|api|fastify|route|hono")
_JS_USE = re.compile(rf"(?<![\w$.])({NAME})\s{{0,9}}\.\s{{0,9}}(use|addHook|register|route)\(")
_CLIENT = re.compile(r"\baxios\b|\bfetch\(|\bky\b|\.extend\(")  # sends requests instead of answering them
_PY_ROUTE = re.compile(rf"""(?m)^([ \t]*)@({NAME})\.({METHODS}|route|api_route)\(\s*["'](/?[^"'\n]{{0,200}})["']""")
_PY_USE = re.compile(rf"(?<![\w.])({NAME})\.(?:include_router|register_blueprint)\(")
_PY_BEFORE = re.compile(rf"(?m)^@({NAME})\.before_request\b[^\n]*\n")
_PY_PREFIX = re.compile(r"""\b(?:url_)?prefix\s*=\s*["']([^"'\n]{0,200})["']""")
_STRING = re.compile(r"""\s*["'`]([^"'`\n]{0,200})["'`]\s*$""")


@dataclass(frozen=True)
class Region:
    module: Module = field(repr=False)
    start: int
    end: int

    @property
    def code(self) -> str:
        return self.module.code[self.start : self.end]

    @property
    def bare(self) -> str:
        return self.module.bare[self.start : self.end]


@dataclass(frozen=True)
class Route:
    module: Module = field(repr=False)
    position: int
    method: str
    path: str  # the whole address, including where its router is added to the app
    own_path: str  # as it's written next to the route
    code: Region  # the route's own code: middleware and handler
    around: tuple[Region, ...] = ()  # middleware that runs before it, from other places
    function: Def | None = None  # the handler, if it's a function of its own

    @property
    def file(self) -> str:
        return self.module.path

    @property
    def name(self) -> str:
        return f"{self.method} {self.path}"

    @property
    def place(self) -> str:
        """Names the route without a line number, so it's the same in the next scan."""
        return f"{self.name} in {self.file}"

    @property
    def location(self) -> str:
        return f"{self.file}:{self.module.line(self.position)}"


@dataclass(frozen=True)
class _Use:
    """One app.use(...) or include_router(...)."""

    module: Module
    owner: str
    position: int
    path: str
    others: tuple[Region, ...]  # its arguments, without the path and the routers
    routers: tuple[tuple[str, str], ...]  # (file, name) of each router it adds
    plugins: tuple[Def, ...]  # functions that add routes to the app they are given


def join(first: str, second: str) -> str:
    return "/" + "/".join(part for part in (first.strip("/"), second.strip("/")) if part)


def _applies(use_path: str, path: str) -> bool:
    start = use_path.split("*")[0].split(":")[0].rstrip("/")
    return not start or f"{path}/".startswith(f"{start}/")


class RouteFinder:
    def __init__(self, code: Code):
        self.code = code
        self.modules = [code.module(path) for path in code.paths]
        found = [raw for module in self.modules for raw in self._find(module)]
        self._owners = {(module.path, owner) for module, _, owner, *_ in found}
        self._places: dict[str, list[int]] = {}
        for module, position, *_ in found:
            self._places.setdefault(module.path, []).append(position)
        self._uses = [use for module in self.modules for use in self._find_uses(module)]
        self.routes = [self._complete(*raw) for raw in found]

    def _find(self, module: Module) -> Iterator[tuple]:
        """Give (module, position, owner, method, path, region, handler) for each route in a file."""
        if module.python:
            yield from self._find_python(module)
            return
        if app := _NEXT_APP.search(module.path):
            address = "/" + _NEXT_GROUP.sub("", app.group(1) + "/").rstrip("/")
            named = [(match.start(), match.group(1), module.find(match.group(1))) for match in _NEXT_EXPORT.finditer(module.bare)]
            named += [
                (function.start if function else 0, method, function)
                for method, local in module.exports.items()
                if method.lower() in METHODS.split("|") and (function := self.code.resolve(module, local))
            ]
            for position, method, function in named:
                if function:
                    yield module, position, "", method, address, Region(function.module, function.start, function.end), function
            return
        if pages := _NEXT_PAGES.search(module.path):
            address = "/" + re.sub(r"/index$", "", pages.group(1))
            function = self.code.resolve(module, "default") or self.code.resolve(module, module.exports.get("default", "default"))
            region = Region(function.module, function.start, function.end) if function else Region(module, 0, len(module.code))
            yield module, function.start if function and function.module is module else 0, "", "ANY", address, region, function
            return
        for match in _JS_ROUTE.finditer(module.code):
            owner, method, path = match.groups()
            opened = module.bare.find("(", match.start())
            if module.bare[match.start()] == " ":
                continue  # an example inside a string
            if opened in module.pairs and self._is_app(module, owner) and self._has_handler(module, match.end(), module.pairs[opened]):
                yield module, match.start(), owner, method.upper(), path, Region(module, match.end(), module.pairs[opened]), None
        for match in _JS_CHAIN.finditer(module.code):
            owner, path = match.groups()
            at = match.end()
            while self._is_app(module, owner) and (chained := _CHAINED.match(module.bare, at)) and chained.end() - 1 in module.pairs:
                closed = module.pairs[chained.end() - 1]
                yield module, chained.start(1), owner, chained.group(1).upper(), path, Region(module, chained.end(), closed), None
                at = closed + 1

    def _is_app(self, module: Module, owner: str) -> bool:
        if not _JS_APP.search(owner):
            return False
        definition = self.code.resolve(module, owner)
        return not (definition and _CLIENT.search(definition.code[:2_000]))

    def _has_handler(self, module: Module, start: int, end: int) -> bool:
        """Tell app.get("/notes", listNotes) apart from a front end's api.post("/notes", note)."""
        pieces = module.pieces(start, end)
        if not pieces:
            return False
        last = module.bare[pieces[-1][0] : pieces[-1][1]].strip()
        first = re.match(NAME, last)
        known = first and (first.group() in module.imports or self.code.resolve(module, last.split("(")[0]))
        return "=>" in last or "function" in last or bool(known)

    def _find_python(self, module: Module) -> Iterator[tuple]:
        for match in _PY_ROUTE.finditer(module.code):
            indent, owner, method, path = match.groups()
            if module.bare[match.start(2)] == " ":
                continue  # an example in a docstring
            opened = module.bare.find("(", match.start())
            header = re.compile(rf"(?m)^{indent}(?:async[ \t]+)?def[ \t]+({NAME})").search(module.bare, match.end(), match.end() + 3_000)
            if opened not in module.pairs or not header:
                continue
            method = method.upper()
            if method.endswith("ROUTE"):
                listed = re.findall(r"[\"'](GET|POST|PUT|PATCH|DELETE)[\"']", module.code[opened : module.pairs[opened]])
                method = "/".join(listed) or "GET"
            function = next((d for d in (module.definitions.get(header.group(1)), module._inner.get(header.group(1))) if d and d.start >= match.start()), None)
            end = function.end if function else module.block_end(header.end(), len(indent))
            start = match.start(2) - 1
            while (line := module.bare.rfind("\n", 0, max(0, start - len(indent) - 1)) + 1) < start and module.bare[line:].lstrip(" \t").startswith("@"):
                start = line + len(indent)  # decorators written above this one
            yield module, match.start(2) - 1, owner, method, path, Region(module, start, end), function

    def _find_uses(self, module: Module) -> Iterator[_Use]:
        for match in (_PY_USE if module.python else _JS_USE).finditer(module.bare):
            opened = match.end() - 1
            pieces = module.pieces(opened + 1, module.pairs.get(opened, opened + 1))
            path = ""
            if module.python:
                prefix = _PY_PREFIX.search(module.code, opened, module.pairs.get(opened, opened))
                path = prefix.group(1) if prefix else ""
            elif pieces and (first := _STRING.match(module.code[pieces[0][0] : pieces[0][1]])):
                path = first.group(1) if match.group(2) != "addHook" else ""
                pieces = pieces[1:]
            others, routers, plugins = [], [], []
            for start, end in pieces:
                text = module.code[start:end].strip()
                inline = re.fullmatch(r"""require\(\s*["']([^"']+)["']\s*\)""", text)
                if inline and (target := self.code._locate(inline.group(1), module.path)):
                    definition = self.code._exported(target, "default", 4)
                else:
                    definition = self.code.resolve(module, text) if re.fullmatch(DOTTED, text) else None
                if definition and (definition.module.path, definition.name) in self._owners:
                    routers.append((definition.module.path, definition.name))
                elif definition and any(definition.start <= p < definition.end for p in self._places.get(definition.module.path, ())):
                    plugins.append(definition)
                elif not self._makes_routes(module, start, end):
                    others.append(Region(module, start, end))
            yield _Use(module, match.group(1), match.start(), path, tuple(others), tuple(routers), tuple(plugins))
        for match in _PY_BEFORE.finditer(module.bare) if module.python else ():
            yield _Use(module, match.group(1), -1, "", (Region(module, match.end(), module.block_end(match.end() + 1, 0)),), (), ())

    def _makes_routes(self, module: Module, start: int, end: int) -> bool:
        """accountRoutes(db), or a variable for it. Login checks in those routes don't protect any others."""
        definition = None
        for _ in range(3):
            name = re.compile(rf"\s*({DOTTED.pattern})").match(module.bare, start, end)
            definition = self.code.resolve(module, name.group(1), (start, end)) if name else None
            if definition is None or definition.kind != "value":
                break
            module, start, end = definition.module, definition.start, definition.end
        return bool(definition) and any(definition.start <= place < definition.end for place in self._places.get(definition.module.path, ()))

    def _surroundings(self, module: Module, owner: str, position: int, path: str, steps: int = 4) -> tuple[list[Region], str]:
        """Everything that runs before a route, and its whole address."""
        regions = []
        definition = self.code.resolve(module, owner)
        if definition and definition.kind == "value":
            regions.append(Region(definition.module, definition.start, definition.end))
            if prefix := _PY_PREFIX.search(definition.code):
                path = join(prefix.group(1), path)
        for use in self._uses:
            if use.module is module and use.owner == owner and use.position < position and _applies(use.path, path):
                regions += use.others
        for use in self._uses if steps else ():
            added = (module.path, owner) in use.routers or any(
                plugin.module is module and plugin.start <= position < plugin.end and plugin.params[:1] == (owner,) for plugin in use.plugins
            )
            if added and not (use.module is module and use.owner == owner):
                more, path = self._surroundings(use.module, use.owner, use.position, join(use.path, path), steps - 1)
                regions += [*use.others, *more]
                break
        return regions, path

    def _complete(self, module: Module, position: int, owner: str, method: str, path: str, region: Region, function: Def | None) -> Route:
        around, whole = self._surroundings(module, owner, position, path) if owner else ([], path)
        return Route(module, position, method, whole if not owner else join("", whole), path, region, tuple(around), function)
