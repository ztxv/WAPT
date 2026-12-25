"""Follows helper functions: what do they do, and does a value they are given get checked?

Functions that the project defines are judged by their code, never by their name. Only functions that come
from packages, whose code WAPT doesn't read, are judged by name.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from functools import lru_cache

from wapt.source.code import DOTTED, NAME, Code, Def, Module
from wapt.source.routes import Region, Route

MAX_STEPS = 4  # how many functions deep a value is followed
MAX_PIECES = 60  # functions read for one route

# -- what counts as checking a value ------------------------------------------------------

_CHECKERS = frozenset(
    "safeparse safeparseasync parseasync validateasync validatesync isvalid isvalidsync number parseint parsefloat bigint isinteger "
    "issafeinteger isnan isfinite int float decimal uuid isinstance model_validate model_validate_json parse_obj parse_raw validate_python "
    "validate_json fullmatch test includes verify jwtverify constructevent exchangecodeforsession verifyotp".split()
)
_CHECKER_NAME = re.compile(r"(?i)validat|sanitiz")
_NOT_A_SCHEMA = re.compile(r"(?i)^(?:json|superjson|qs|querystring|url|path|marked|date|ya?ml|csv|papa|cookies?|acorn|devalue|dayjs|ms|bytes|ejson)$")
_VALIDATION_PACKAGE = re.compile(r"^(?:zod|valibot|yup|joi|ajv|superstruct|arktype|@sinclair/typebox|validator|express-validator|class-validator|runtypes|io-ts|celebrate)\b")
_SCHEMA = re.compile(r"(?i)\bz\.|\bjoi\b|\byup\b|\bajv\b|\bv\.\w+\(|\bType\.\w+\(|superstruct|arktype|TypeAdapter|\bSchema\b|\.compile\(")
_MODEL_BASE = re.compile(r"BaseModel|SQLModel|BaseSettings|Schema|Form\b|Serializer|Struct\b")
_CHECKED_AFTER = re.compile(r"(?:\??\.[\w$]+|\[[^\]\n]{0,80}\]){0,3}\s{0,9}(?:instanceof\b|\??\.length\s{0,9}[<>]|\s+(?:not\s+)?in\s+[A-Z])")
_CHECKED_BEFORE = re.compile(r"\btypeof\s{1,9}(?:\(\s*)?$")
# Middleware from a package that checks the input before the handler sees it.
_CHECKING_MIDDLEWARE = re.compile(r"""(?i)\b[zs]?validator\(|\bvalidat\w*\(|\bcelebrate\(|checkSchema\(|\b(?:body|query|param|check)\(\s*["'`]|\bschema\s*:""")

# -- reading input ------------------------------------------------------------------------

_BODY, _QUERY, _PARAMS = "body", "query", "params"
_JS_KINDS = {
    "body": _BODY, "json": _BODY, "formData": _BODY, "text": _BODY, "parseBody": _BODY, "query": _QUERY, "queries": _QUERY,
    "params": _PARAMS, "param": _PARAMS, "valid": _BODY,
}  # fmt: skip
_JS_CALLED = frozenset(("json", "formData", "text", "parseBody", "queries", "param", "valid"))
_PY_KINDS = {
    "get_json": _BODY, "json": _BODY, "form": _BODY, "values": _BODY, "files": _BODY, "data": _BODY, "body": _BODY, "POST": _BODY,
    "args": _QUERY, "query_params": _QUERY, "GET": _QUERY, "path_params": _PARAMS,
}  # fmt: skip
_JS_REQUESTS = ("req", "request", "_req", "c.req", "ctx.request", "ctx.req")
_PY_REQUESTS = ("request", "self.request", "req")
_SEARCH = re.compile(r"(?<![\w$])searchParams(?=\??\.(?:get|getAll|entries|has)\(|\s{0,9}\))")
_FASTAPI_OWN = re.compile(r"\b(?:Request|Response|WebSocket|BackgroundTasks|Depends|Security|SecurityScopes|Header|Cookie|UploadFile|File)\b")
_PY_LOOSE = re.compile(r"^(?:Annotated\[\s*)?(?:typing\.)?(?:dict|Dict|Any|object|Mapping|list|List)\b(?!\[\s*(?:int|float|bool|UUID|date|[A-Z]\w*\s*\]))")


@dataclass(frozen=True)
class Read:
    """One place where a route takes something the visitor sent."""

    module: Module = field(repr=False)
    start: int
    end: int
    kind: str
    label: str


@lru_cache(maxsize=256)
def _read_pattern(names: tuple[str, ...], python: bool) -> re.Pattern[str]:
    kinds = _PY_KINDS if python else _JS_KINDS
    return re.compile(rf"(?<![\w$.])(?:{'|'.join(map(re.escape, names))})\??\.({'|'.join(kinds)})(?![\w$])((?:<[^()]{{0,200}}>)?\s{{0,9}}\()?")


class Follower:
    def __init__(self, code: Code):
        self.code = code
        self._helpers: dict[tuple, bool] = {}
        self._busy: set[tuple] = set()
        self._names: dict[tuple, list[tuple[int, int, str, Def]]] = {}
        self._assigned: dict[tuple, list[tuple[set[str], int, int]]] = {}

    # -- reading everything a piece of code leads to --------------------------------------

    def names(self, region: Region) -> list[tuple[int, int, str, Def]]:
        """Names in some code that the project itself defines, as (start, end, name, definition)."""
        key = (region.module.path, region.start, region.end)
        if key not in self._names:
            self._names[key] = self._find_names(region)
        return self._names[key]

    def _find_names(self, region: Region) -> list[tuple[int, int, str, Def]]:
        found = []
        for match in DOTTED.finditer(region.module.bare, region.start, region.end):
            words = match.group().replace("?.", ".").split(".")
            for size in range(min(len(words), 3), 0, -1):
                name = ".".join(words[:size])
                definition = self.code.resolve(region.module, name.removeprefix("this."), (region.start, region.end))
                if definition and not (definition.module is region.module and definition.start <= region.start < definition.end):
                    end = match.start() + len(re.match(rf"(?:[\w$]+\??\.?){{{size}}}", match.group()).group().rstrip("?."))
                    found.append((match.start(), end, name, definition))
                    break
        return found

    def own_text(self, region: Region) -> str:
        """The region's code without names the project defines, so nobody is fooled by a good name."""
        text, base = list(region.code), region.start
        for start, end, _, _ in self.names(region):
            text[start - base : end - base] = " " * (end - start)
        return "".join(text)

    def leads_to(self, region: Region, steps: int = 3) -> list[Def]:
        """Every definition that this code uses, and what those use, nearest first."""
        found: dict[tuple, Def] = {}
        level = [region]
        for _ in range(steps):
            after = []
            for piece in level:
                for _, _, _, definition in self.names(piece):
                    if definition.key not in found and len(found) < MAX_PIECES:
                        found[definition.key] = definition
                        after.append(Region(definition.module, definition.start, definition.end))
            level = after
        return list(found.values())

    # -- does this value get checked? -----------------------------------------------------

    def _is_model(self, definition: Def, steps: int = 4) -> bool:
        head = re.match(rf"class\s+{NAME}\s*\(([^)]*)\)", definition.code)
        if not head:
            return False
        if _MODEL_BASE.search(head.group(1)):
            return True
        bases = [self.code.resolve(definition.module, name) for name in re.findall(DOTTED, head.group(1))]
        return steps > 0 and any(base and base.kind == "class" and self._is_model(base, steps - 1) for base in bases)

    def _checks_argument(self, module: Module, opened: int, index: int, steps: int) -> bool:
        """Does the call with this bracket check its argument number `index`?"""
        before = re.sub(r"<[^<>()]{0,200}>\s*$", "", module.code[max(0, opened - 200) : opened]).rstrip()
        match = re.search(rf"((?:(?:{NAME}|\)|\]|/[a-z]*)\??\.)*)({NAME})$", before)
        if not match:
            return False
        receiver, last = match.group(1).replace("?.", ".").rstrip("."), match.group(2)
        dotted = f"{receiver}.{last}".lstrip(".").removeprefix("this.")
        definition = self.code.resolve(module, dotted) if re.fullmatch(DOTTED, dotted) else None
        if definition:
            if definition.kind == "function":
                return self._function_checks(definition, index, steps)
            if definition.kind == "class":
                return self._is_model(definition)
            return bool(_SCHEMA.search(definition.code) or _CHECKER_NAME.search(definition.code))
        if last in ("parse", "decode", "validate", "load", "check", "is", "assert", "create"):
            return self._is_schema(module, receiver, last)
        if last == "len":
            return bool(re.match(r"\)\s{0,9}[<>]", module.bare[module.pairs[opened] : module.pairs[opened] + 12]))
        return last.lower() in _CHECKERS or (last.startswith("is") and receiver == "validator") or bool(_CHECKER_NAME.search(last))

    def _is_schema(self, module: Module, receiver: str, last: str) -> bool:
        """Is `receiver.parse(...)` a schema checking its input, or something like JSON.parse?"""
        root = receiver.split(".")[0]
        if not receiver:
            origin = module.imports.get(last)
            return bool(origin and _VALIDATION_PACKAGE.match(origin.source)) or last == "validate"
        definition = self.code.resolve(module, root) if re.fullmatch(NAME, root) else None
        if definition:
            return bool(_SCHEMA.search(definition.code)) or definition.kind == "class" and self._is_model(definition)
        if root in module.imports:
            return bool(_VALIDATION_PACKAGE.match(module.imports[root].source) or re.search(r"(?i)schema|shape|input|validat", root + module.imports[root].source))
        if last in ("load", "check", "is", "assert", "create", "decode"):
            return root in (")", "]") or bool(re.search(r"(?i)schema|\bValue\b", receiver))
        return not _NOT_A_SCHEMA.match(root)

    def _function_checks(self, function: Def, index: int, steps: int) -> bool:
        """Does this project function check its parameter number `index`?"""
        if steps <= 0 or not function.params:
            return False
        key = (*function.key, index)
        if key not in self._helpers:
            if key in self._busy:
                return False  # it calls itself
            self._busy.add(key)
            parameter = function.params[min(index, len(function.params) - 1)]
            names = set(re.findall(NAME, parameter)) if parameter.startswith(("{", "[")) else {re.match(NAME, parameter).group()} if re.match(NAME, parameter) else set()
            region = Region(function.module, function.body, function.end)
            self._helpers[key] = self._names_checked(names, region, function.body, steps - 1)
            self._busy.discard(key)
        return self._helpers[key]

    def _names_checked(self, names: set[str], region: Region, after: int, steps: int) -> bool:
        module = region.module
        seen: set[str] = set()
        while names - seen:
            name = min(names - seen)
            seen.add(name)
            for match in re.compile(rf"(?<![\w$.]){re.escape(name)}(?![\w$])").finditer(module.bare, after, region.end):
                if self._checked_here(module, match.start(), match.end(), region.start, steps):
                    return True
            if len(seen) < 12:  # const { title } = body
                for bound, start, end in self._assignments(region):
                    if re.match(rf"(?:await\s+)?(?:String\(\s*)?{re.escape(name)}(?![\w$])(?!\s*\()", module.bare[start:end].strip()):
                        names |= bound
        return False

    def _checked_here(self, module: Module, start: int, end: int, floor: int, steps: int) -> bool:
        if _CHECKED_BEFORE.search(module.bare[max(floor, start - 30) : start]) or _CHECKED_AFTER.match(module.bare, end):
            return True
        for opened, index in module.calls_around(start, floor):
            if self._checks_argument(module, opened, index, steps):
                return True
        return False

    def _assignments(self, region: Region) -> list[tuple[set[str], int, int]]:
        """Every `const x = ...` in some code, as (the names, where the value starts, where it ends)."""
        key = (region.module.path, region.start, region.end)
        if key not in self._assigned:
            self._assigned[key] = self._find_assignments(region)
        return self._assigned[key]

    @staticmethod
    def _find_assignments(region: Region) -> list[tuple[set[str], int, int]]:
        module, found = region.module, []
        if module.python:
            for match in re.compile(rf"(?m)^[ \t]*({NAME}(?:[ \t]*,[ \t]*{NAME})*)[ \t]*(?::[^=\n]+)?=(?!=)[ \t]*").finditer(module.bare, region.start, region.end):
                found.append((set(re.findall(NAME, match.group(1))), match.end(), module.expression_end(match.end())))
            return found
        for match in re.compile(rf"(?:\b(?:const|let|var)\s+|(?<=[;{{}}\n])[ \t]*)(?=[{{\[]|{NAME}\s*(?::[^=;\n]*)?=(?![=>]))").finditer(module.bare, region.start, region.end):
            at = match.end()
            if module.bare[at] in "{[":
                closed = module.pairs.get(at)
                if closed is None:
                    continue
                names = set()
                for a, b in module.pieces(at + 1, closed):  # { a, b: c = 1, ...rest }
                    words = re.findall(NAME, module.bare[a:b].split("=")[0])
                    names |= set(words[-1:])
                at = closed + 1
            else:
                name = re.compile(NAME).match(module.bare, at)
                names, at = {name.group()}, name.end()
            equals = re.compile(r"\s*(?::[^=;\n]*)?=(?![=>])\s*").match(module.bare, at)
            if equals:
                found.append((names, equals.end(), module.expression_end(equals.end())))
        return found

    def is_checked(self, read: Read, region: Region, steps: int = MAX_STEPS) -> bool:
        module = region.module
        if self._checked_here(module, read.start, read.end, region.start, steps):
            return True
        if module.python and re.match(r"\.get\([^()\n]*\btype\s*=", module.bare[read.end : read.end + 200]):
            return True  # request.args.get("page", type=int)
        for names, start, end in self._assignments(region):
            if start <= read.start < end:
                return self._names_checked(set(names), region, start, steps)
        return False

    # -- what a route reads ---------------------------------------------------------------

    def _direct_reads(self, region: Region, extra: tuple[str, ...] = ()) -> list[Read]:
        module, found = region.module, []
        # Hono's c.json() sends an answer. What the visitor sent is in c.req.
        names = (_PY_REQUESTS if module.python else _JS_REQUESTS) + tuple(n for n in extra if re.fullmatch(NAME, n) and n not in ("c", "ctx", "context"))
        kinds = _PY_KINDS if module.python else _JS_KINDS
        for match in _read_pattern(names, module.python).finditer(module.bare, region.start, region.end):
            word, called = match.groups()
            if (not module.python and word in _JS_CALLED and not called) or re.match(r"\s*=(?![=>])", module.bare[match.end() : match.end() + 9]):
                continue
            end = module.pairs.get(match.end() - 1, match.end() - 1) + 1 if called else match.end()
            found.append(Read(module, match.start(), end, "valid" if word == "valid" else kinds[word], match.group().rstrip("( ")))
        if not module.python:
            found += [Read(module, m.start(), m.end(), _QUERY, "searchParams") for m in _SEARCH.finditer(module.bare, region.start, region.end)]
        return found

    def input_of(self, route: Route) -> tuple[bool, str | None]:
        """Return (does it read input, what it reads without a visible check)."""
        checked: set[str] = set()
        missing: dict[str, str] = {}

        def judge(read: Read, region: Region) -> None:
            if read.kind == "valid" or self.is_checked(read, region):
                checked.add(read.kind)
            else:
                missing.setdefault(read.kind, read.label)

        everything = False
        done: set[tuple] = set()
        queue = [(route.code, self._first_parameters(route), True)]
        while queue and len(done) < MAX_PIECES:
            region, requests, is_route = queue.pop(0)
            module = region.module
            inline = module.functions_in(region.start, region.end) if is_route and not route.function else []
            for read in self._direct_reads(region, requests):
                judge(read, region)
            if is_route and not everything:
                outside = self.own_text(region)
                for function in inline:
                    outside = outside[: function.start - region.start] + " " * (function.end - function.start) + outside[function.end - region.start :]
                everything = bool(_CHECKING_MIDDLEWARE.search(outside)) and not route.function
            for start, end, _, definition in self.names(region):
                if definition.kind != "function" or not definition.params or definition.key in done:
                    continue
                opened = re.compile(r"\s{0,9}\(").match(module.bare, end)
                in_handler = route.function is not None or not is_route or any(f.start <= start < f.end for f in inline)
                if not in_handler:  # a handler or middleware given by name, or made by a function such as validate(shape)
                    done.add(definition.key)
                    inner = definition.module.functions_in(definition.body, definition.end) if opened else []
                    parameters = (definition.params[0], *(f.params[0] for f in inner if f.params))
                    queue.append((Region(definition.module, definition.body, definition.end), parameters, False))
                elif opened and opened.end() - 1 in module.pairs:
                    self._helper_read(region, requests, start, opened.end() - 1, definition, judge)

        if route.function and route.module.python and "route(" not in route.code.code[:200].split("\n")[0]:
            self._typed_parameters(route, checked, missing)
        if everything:
            checked |= set(missing)
        unchecked = [missing[kind] for kind in missing if kind not in checked and (kind != _PARAMS or not checked)]
        return bool(checked or missing), unchecked[0] if unchecked else None

    def _first_parameters(self, route: Route) -> tuple[str, ...]:
        functions = [route.function] if route.function else route.module.functions_in(route.code.start, route.code.end)
        return tuple(f.params[0] for f in functions if f.params and not route.module.python)

    def _helper_read(self, region: Region, requests: tuple[str, ...], start: int, opened: int, helper: Def, judge) -> None:
        """Look at readBody(request): does the helper check what it reads, or hand it back as it came?"""
        module = region.module
        names = {*requests, *_JS_REQUESTS, *_PY_REQUESTS, "c", "ctx"}
        for index, (a, b) in enumerate(module.pieces(opened + 1, module.pairs[opened])):
            if module.bare[a:b].strip() not in names or index >= len(helper.params):
                continue
            inside = Region(helper.module, helper.body, helper.end)
            used = re.search(r"(?:[=(,:?&|]|\breturn|=>|\bawait)\s*$", re.sub(r"\bawait\s*$", "", module.bare[max(region.start, start - 60) : start]))
            for read in self._direct_reads(inside, (helper.params[index],)):
                if self.is_checked(read, inside):
                    judge(Read(helper.module, read.start, read.end, "valid", read.label), inside)
                elif used:
                    judge(Read(module, start, module.pairs[opened] + 1, read.kind, f"{read.label} (through {helper.name})"), region)

    def _typed_parameters(self, route: Route, checked: set[str], missing: dict[str, str]) -> None:
        """FastAPI checks each parameter against its type, so only a loose type such as dict lets anything in."""
        module, function = route.module, route.function
        opened = module.bare.find("(", function.start)
        for start, end in module.pieces(opened + 1, module.pairs.get(opened, opened + 1)):
            name, colon, rest = module.code[start:end].strip().partition(":")
            kind, _, default = rest.partition("=") if colon else ("", "", name.partition("=")[2])
            kind = kind.strip()
            definition = self.code.resolve(module, kind) if re.fullmatch(DOTTED, kind) else None
            if _FASTAPI_OWN.search(rest) or (definition and definition.kind == "value" and _FASTAPI_OWN.search(definition.code)) or name.startswith("*"):
                continue
            if _PY_LOOSE.match(kind) or (not kind and "Body(" in default):
                missing.setdefault(name.strip(), f"{name.strip()}: {kind}" if kind else name.strip())
            elif kind:
                checked.add(name.strip())
