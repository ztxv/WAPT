"""API routes with no visible login check or input check.

This looks for words, not meaning. It knows Next.js route files, Express-style calls
(Express, Fastify, Hono), and Flask and FastAPI decorators.
"""

from __future__ import annotations

import re
from bisect import bisect_left
from collections.abc import Iterator
from dataclasses import dataclass

from wapt.models import Outcome
from wapt.rulebook import RuleBook
from wapt.source.project import Project, without_comments

_NEXT_APP = re.compile(r"(?:^|/)app/(.*?)/?route\.(?:js|ts|mjs)$")
_NEXT_PAGES = re.compile(r"(?:^|/)pages/(api/.*)\.(?:js|ts|jsx|tsx)$")
_NEXT_METHOD = re.compile(r"export\s+(?:async\s+)?(?:function|const)\s+(GET|POST|PUT|PATCH|DELETE)\b")
_JS_ROUTE = re.compile(
    r"""\b(\w{1,60})\s{0,9}\.\s{0,9}(get|post|put|patch|delete)\(\s{0,99}["'`](/[^"'`\n]{0,200})["'`]\s{0,9},"""
)
_JS_APP = re.compile(r"(?i)app|router|server|api|fastify|route")
_PY_ROUTE = re.compile(r"""(?m)^@\w+\.(get|post|put|patch|delete|route)\(\s*["'](/[^"'\n]{0,200})["']([^\n]*)""")
_PY_FUNCTION = re.compile(r"(?m)^(?:async )?def ")
_PY_END = re.compile(r"(?m)^(?=@|class |if __name__)")
_MAX_ROUTE = 6_000  # characters read after a route's first line

_PUBLIC_ROUTE = re.compile(
    r"(?i)log-?(?:in|out)|sign-?(?:in|up|out)|register|auth|health|status|ping|webhook|callback|public|csrf|"
    r"forgot|reset|verify|contact|newsletter|subscribe|robots|sitemap"
)
_AUTH = re.compile(
    r"(?i)auth(?!or)|(?<!db\.)session(?!maker|local|storage)|get_?user|current_?user|require_?user|jwt|verify_?token|"
    r"clerk|passport|login_required|permission|is_?admin|bearer|api_?key|constructEvent|signature|verify_?(?:id)?_?token"
)
_AUTH_PY = re.compile(
    r"(?i)auth(?!or)|\bsession(?:\[|\.get\()|current_?user|get_?user|jwt|verify_?token|login_required|permission|"
    r"is_?admin|bearer|api_?key|signature|security\("
)
_READS_INPUT = re.compile(
    r"\breq(?:uest)?\.(?:body|query|params|form|args|files|json|values|get_json)\b|await\s+req(?:uest)?\.(?:json|formData|text|form|body)\(|"
    r"\bc\.req\.(?:json|query|param|parseBody)\(|searchParams"
)
_CHECKS_INPUT = re.compile(
    r"(?i)\bzod\b|\bz\.|safeParse|(?<!JSON)\.parse(?:Async)?\(|\bjoi\b|\byup\b|valibot|\bajv\b|validat|sanitiz|schema|\btypeof\b|"
    r"Number\(|Number\.is|parseInt|parseFloat|isinstance|\.test\(|instanceof|\bint\(|\bfloat\(|type=int|pydantic|marshmallow|wtforms"
)


@dataclass(frozen=True)
class Route:
    file: str
    line: int
    name: str  # such as "POST /api/notes"
    path: str
    code: str

    @property
    def place(self) -> str:
        """Names the route without a line number, so it's the same in the next scan."""
        return f"{self.file}: {self.name}"

    @property
    def has_auth(self) -> bool:
        return bool((_AUTH_PY if self.file.endswith(".py") else _AUTH).search(self.code))


def find_routes(path: str, text: str) -> Iterator[Route]:
    breaks = [match.start() for match in re.finditer("\n", text)]

    def line(position: int) -> int:
        return bisect_left(breaks, position) + 1

    if path.endswith(".py"):
        for match in _PY_ROUTE.finditer(text):
            method, address, rest = match.groups()
            if method == "route":
                listed = re.findall(r"[\"'](GET|POST|PUT|PATCH|DELETE)[\"']", rest)
                method = "/".join(listed) or "GET"
            limit = match.end() + _MAX_ROUTE
            body = _PY_FUNCTION.search(text, match.end(), limit)
            end = _PY_END.search(text, body.end() if body else match.end(), limit)
            code = text[match.start() : end.start() if end else limit]
            yield Route(path, line(match.start()), f"{method.upper()} {address}", address, code)
        return

    if app := _NEXT_APP.search(path):
        methods = [m.group(1) for m in _NEXT_METHOD.finditer(text)]
        if methods:
            address = "/" + app.group(1)
            first = _NEXT_METHOD.search(text)
            yield Route(path, line(first.start() if first else 0), f"{'/'.join(methods)} {address}", address, text)
        return
    if pages := _NEXT_PAGES.search(path):
        address = "/" + re.sub(r"/index$", "", pages.group(1))
        found = re.search(r"export\s+default", text)
        yield Route(path, line(found.start() if found else 0), address, address, text)
        return

    matches = [match for match in _JS_ROUTE.finditer(text) if _JS_APP.search(match.group(1))]
    # Middleware for the whole file, such as app.use(requireLogin), counts for every route in it.
    shared = " ".join(m.group() for m in re.finditer(r"\.(?:use|addHook)\([^\n]{0,200}", text) if _AUTH.search(m.group()))[:1_000]
    for number, match in enumerate(matches):
        end = matches[number + 1].start() if number + 1 < len(matches) else len(text)
        code = shared + text[match.start() : min(end, match.start() + _MAX_ROUTE)]
        yield Route(path, line(match.start()), f"{match.group(2).upper()} {match.group(3)}", match.group(3), code)


def _routes(project: Project) -> list[Route]:
    found = []
    for path, text in project.files.items():
        if path.endswith((".sql", ".json", ".txt", ".lock")):
            continue
        routes = list(find_routes(path, without_comments(path, text)))
        if routes:
            project.used.add(path)
        found += routes
    return found


def _start(project: Project) -> tuple[list[Route], Outcome]:
    routes = _routes(project)
    outcome = Outcome(problems=list(project.problems))
    if not routes:
        outcome.note("No API routes were found. WAPT knows Next.js, Express, Fastify, Hono, Flask and FastAPI.")
    return routes, outcome


def check_auth(project: Project, rules: RuleBook) -> Outcome:
    routes, outcome = _start(project)
    outcome.looked(*(route.place for route in routes))
    open_routes = [route for route in routes if not route.has_auth]
    for path, text in project.files.items():
        if open_routes and re.search(r"(?:^|/)(?:middleware|proxy)\.(?:js|ts)$", path) and _AUTH.search(without_comments(path, text)):
            project.used.add(path)
            outcome.gap(
                f"{path} mentions logins, so it may protect the routes that have no login check of their own. WAPT can't "
                f"tell, so check its list of addresses for: {', '.join(sorted({route.name for route in open_routes}))}."
            )
            return outcome
    public = [route for route in open_routes if _PUBLIC_ROUTE.search(route.path)]
    for route in open_routes:
        if route not in public:
            outcome.add(
                rules["SOURCE-001"],
                f"{route.file}:{route.line}",
                ("Route", route.name),
                subject=route.name,
                about=route.place,
                places=[route.place],
            )
    if public:
        outcome.note("Skipped because they look public on purpose: " + ", ".join(sorted({r.name for r in public})))
    return outcome


def check_input(project: Project, rules: RuleBook) -> Outcome:
    routes, outcome = _start(project)
    for route in routes:
        used = _READS_INPUT.search(route.code)
        if used:
            outcome.looked(route.place)
        if used and not _CHECKS_INPUT.search(route.code):
            outcome.add(
                rules["SOURCE-002"],
                f"{route.file}:{route.line}",
                ("Route", route.name),
                ("Reads", used.group()),
                subject=route.name,
                about=route.place,
                places=[route.place],
            )
    if routes and not outcome.looked_at:
        outcome.note(f"WAPT saw {len(routes)} API routes, and none of them reads input in a way it recognises.")
    return outcome
