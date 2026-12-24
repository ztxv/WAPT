"""API routes with no visible login check or input check."""

from __future__ import annotations

import re

from wapt.models import Outcome
from wapt.rulebook import RuleBook
from wapt.source.code import Def
from wapt.source.follow import Follower
from wapt.source.project import Project
from wapt.source.routes import Region, Route

_MIDDLEWARE = re.compile(r"(?:^|/)(?:middleware|proxy)\.(?:js|ts|mjs)$")
_PUBLIC_ROUTE = re.compile(
    r"(?i)log-?(?:in|out)|sign-?(?:in|up|out)|register|auth|health|status|ping|webhook|callback|public|csrf|"
    r"forgot|reset|verify|contact|newsletter|subscribe|robots|sitemap"
)
# Names from packages, or plain signs in the route itself, that a login check is there.
_AUTH = re.compile(
    r"(?i)auth(?!or)|(?<!db\.)\bsession(?!maker|local|storage|s\b)|get_?user|current_?user|require_?user|\breq\.user\b|jwt|verify_?token|"
    r"clerk|passport|login_required|permission|is_?admin|bearer|api_?key|constructEvent|signature|verify_?(?:id)?_?token"
)
_AUTH_PY = re.compile(
    r"(?i)auth(?!or)|\brequest\.session\b|(?<![\w.])session\[|current_?user|get_?user|jwt|verify_?token|login_required|"
    r"permission|is_?admin|bearer|api_?key|signature|security\("
)
_AUTH_TEXT = re.compile(r"(?i)(?<![\w.])session\.get\(\s*[\"']|[\"'`](?:authorization|x-api-key|[\w-]*signature|[\w-]*session[\w-]*|sid|[\w-]*token)[\"'`]")
# Signs inside a helper that the project wrote, where words such as "auth" alone prove nothing.
_KNOWS_VISITOR = re.compile(
    r"(?i)\b40[13]\b|unauthori[sz]ed|forbidden|not (?:signed|logged) in|(?:get|current)_?User\(|getClaims\(|get(?:Server)?Session\(|jwt\.|"
    r"jwtVerify|verify_?(?:id_?)?token|passport\.authenticate|\bauth\(\)|\.protect\(|login_required|HTTPBearer|OAuth2|APIKey|timingSafeEqual|"
    r"compare_digest|constructEvent|\breq(?:uest)?\.(?:user|session|auth)\b|(?<![\w.])session(?:\[|\.get\(\s*[\"'])"
)
_TURNS_AWAY = re.compile(
    r"(?i)\b40[13]\b|unauthori[sz]ed|forbidden|\bredirect|\b(?:jwt|bearerAuth|basicAuth)\(|\.protect\(|passport\.authenticate|login_required|withAuth|authMiddleware|\babort\("
)
_ONLY_SETS_UP = re.compile(r"passport\.(?:initialize|session)\(\)|\b(?:express)?[sS]ession\(|\bcookie(?:Session|Parser)\(|clerkMiddleware\(\s*\)")


def _is_middleware(definition: Def) -> bool:
    """A function that gets `next`, or that makes one, such as requireUser(db)."""
    functions = [definition, *(definition.module.functions_in(definition.body, definition.end) if definition.kind == "function" else ())]
    return any({"next", "call_next"} & set(function.params) for function in functions)


def _shows_login(follower: Follower, region: Region, is_around: bool) -> bool:
    module = region.module
    text = follower.own_text(region)
    if is_around:
        text = _ONLY_SETS_UP.sub(lambda match: " " * len(match.group()), text)
        if module.functions_in(region.start, region.end) and not _TURNS_AWAY.search(text):
            text = ""  # it may note who the visitor is, but it lets everyone through
    # Words inside strings, such as a table called sessions, prove nothing.
    without_strings = "".join(a if a == b else " " for a, b in zip(text, region.bare))
    if (_AUTH_PY if module.python else _AUTH).search(without_strings) or _AUTH_TEXT.search(text):
        return True
    turned_away_here = bool(_TURNS_AWAY.search(text))
    for definition in follower.leads_to(region):
        # Middleware and dependencies only protect a route if they can stop the request.
        runs_before = is_around or definition.module.python or _is_middleware(definition)
        if _KNOWS_VISITOR.search(definition.code) and (not runs_before or turned_away_here or _TURNS_AWAY.search(definition.code)):
            return True
    return False


def has_login_check(follower: Follower, route: Route) -> bool:
    return _shows_login(follower, route.code, False) or any(_shows_login(follower, region, True) for region in route.around)


def _is_public(route: Route) -> bool:
    """Login pages, health checks, the home page, and the catch-all route that sends a front end's own page."""
    sends_front_end = "*" in route.own_path and "sendFile(" in route.code.code
    return bool(_PUBLIC_ROUTE.search(route.own_path)) or route.name == "GET /" or sends_front_end


def _start(project: Project) -> tuple[list[Route], Outcome]:
    outcome = Outcome(problems=list(project.problems))
    project.used.update(route.file for route in project.routes)
    if not project.routes:
        outcome.note("No API routes were found. WAPT knows Next.js, Express, Fastify, Hono, Flask and FastAPI.")
    return project.routes, outcome


def middleware_files(project: Project) -> list[str]:
    return [path for path in project.code.paths if _MIDDLEWARE.search(path)]


def _protecting_file(project: Project) -> str | None:
    """A Next.js middleware file that can turn visitors away, which might cover any route."""
    for path in middleware_files(project):
        module = project.code.module(path)
        region = Region(module, 0, len(module.code))
        code = "\n".join([_ONLY_SETS_UP.sub("", module.code), *(d.code for d in project.follower.leads_to(region))])
        if (_AUTH.search(code) and _TURNS_AWAY.search(code)) or re.search(r"next-auth/middleware|export\s*\{\s*auth\b", code):
            return path
    return None


def check_auth(project: Project, rules: RuleBook) -> Outcome:
    routes, outcome = _start(project)
    outcome.looked(*(route.place for route in routes))
    unprotected = [route for route in routes if not has_login_check(project.follower, route)]
    public = [r for r in unprotected if _is_public(r)]
    unprotected = [route for route in unprotected if route not in public]
    if unprotected and (path := _protecting_file(project)):
        project.used.add(path)
        outcome.gap(
            f"{path} mentions logins, so it may protect the routes that have no login check of their own. WAPT can't "
            f"tell, so check its list of addresses for: {', '.join(sorted({route.name for route in unprotected}))}.",
            *(route.place for route in unprotected),
        )
        unprotected = []
    for route in unprotected:
        outcome.add(
            rules["SOURCE-001"], route.location, ("Route", route.name), subject=route.name, about=route.place, places=[route.place]
        )
    if public:
        outcome.note("Skipped because they look public on purpose: " + ", ".join(sorted({r.name for r in public})))
    return outcome


def check_input(project: Project, rules: RuleBook) -> Outcome:
    routes, outcome = _start(project)
    for route in routes:
        reads, unchecked = project.follower.input_of(route)
        if reads:
            outcome.looked(route.place)
        if unchecked:
            outcome.add(
                rules["SOURCE-002"],
                route.location,
                ("Route", route.name),
                ("Reads", unchecked),
                subject=route.name,
                about=route.place,
                places=[route.place],
            )
    if routes and not outcome.looked_at:
        outcome.note(f"WAPT saw {len(routes)} API routes, and none of them reads input in a way it recognises.")
    return outcome
