"""Password logins: is there a limit on attempts, and do they take as long when the email doesn't exist?"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass, field

from wapt.models import Outcome
from wapt.rulebook import RuleBook
from wapt.source.code import DOTTED, NAME, Def, Module
from wapt.source.follow import Follower
from wapt.source.project import Project
from wapt.source.route_checks import has_login_check, middleware_files
from wapt.source.routes import Region, Route
from wapt.source.settings import Reader, Settings, ifs

_CALL = re.compile(rf"({DOTTED.pattern})\s{{0,9}}\(")
_COMPARES = frozenset(("comparesync", "check_password_hash", "checkpw", "check_password", "verifypassword", "verify_password", "verify_and_update", "scryptverify"))
_HASHER = re.compile(r"(?i)argon|bcrypt|scrypt|passw|pwd|hasher|CryptContext|pbkdf")
_LOGIN_NAME = re.compile(r"(?i)log_?-?in|sign_?-?in|authori[sz]e$|authenticate|session|token")
_LIMIT = re.compile(
    r"(?i)rate_?-?limit|\blimiter\(|slow_?down\(|throttl|express-?brute|\b429\b|too many|attempts?\b|failed_?(?:login|count|tries)|"
    r"lock(?:ed)?_?(?:out|until)|default_limits"
)
_APP_LIMIT = re.compile(r"\bdefault_limits\s*=\s*\[?\s*[\"'(\w]|RATELIMIT_DEFAULT")
# What a visitor typed, as opposed to what's stored about the account.
_TYPED = re.compile(r"(?i)^(?:password|pass|pw|pwd|plain\w*|typed\w*|body|data|input|form\w*|details|payload|parsed|fields|values|req|request|c|ctx|credentials?|creds|login\w*|await|str|true|false|none|null|undefined)$")
_LEAVES = re.compile(r"\b(?:return|throw|raise|abort)\b")
_NO_LOGIN = "WAPT found no code here that checks a password. If a service such as Supabase or Clerk does that for you, there is nothing to look at."


@dataclass(frozen=True)
class Login:
    name: str
    place: str
    region: Region = field(repr=False)
    around: tuple[Region, ...] = field(default=(), repr=False)

    @property
    def location(self) -> str:
        return f"{self.region.module.path}:{self.region.module.line(self.region.start)}"


class LoginFinder:
    def __init__(self, project: Project):
        self.code, self.follower = project.code, project.follower
        self._verifies: dict[tuple, bool] = {}
        self.logins = list(self._find(project.routes))

    def _is_compare(self, module: Module, dotted: str) -> bool:
        """Is this a package's function for comparing a password with its stored hash?"""
        dotted = dotted.replace("?.", ".")
        first, _, _ = dotted.partition(".")
        receiver, _, last = dotted.rpartition(".")
        if last.lower() in _COMPARES:
            return True
        if last.lower() not in ("verify", "compare"):
            return False
        origin = module.imports.get(first)
        definition = self.code.resolve(module, first) if receiver else None
        return bool(_HASHER.search(f"{receiver} {origin.source if origin else ''} {definition.code[:500] if definition else ''}"))

    def compares(self, region: Region, steps: int = 3) -> list[tuple[int, Def | None]]:
        """Each place that compares a password: where its bracket opens, and the helper that does it."""
        found = []
        for match in _CALL.finditer(region.module.bare, region.start, region.end):
            helper = self.code.resolve(region.module, match.group(1).removeprefix("this."))
            if helper and helper.kind == "function":
                if helper.start <= region.start < helper.end and helper.module is region.module:
                    continue
                if steps and self._helper_compares(helper, steps - 1):
                    found.append((match.end() - 1, helper))
            elif self._is_compare(region.module, match.group(1)):
                found.append((match.end() - 1, None))
        return [(opened, helper) for opened, helper in found if opened in region.module.pairs]

    def _helper_compares(self, helper: Def, steps: int) -> bool:
        if helper.key not in self._verifies:
            self._verifies[helper.key] = False  # in case it calls itself
            self._verifies[helper.key] = bool(self.compares(Region(helper.module, helper.body, helper.end), steps))
        return self._verifies[helper.key]

    def _find(self, routes: list[Route]) -> Iterator[Login]:
        reached: set[tuple] = set()
        for route in routes:
            region = route.code
            if not self.compares(region):
                # router.post("/login", limiter, controller.login): the handler has a name of its own
                named = [Region(d.module, d.start, d.end) for _, _, _, d in self.follower.names(region) if d.kind == "function"]
                region = next((handler for handler in named if self.compares(handler)), None)
                if region is None:
                    continue
            reached |= {route.function.key} if route.function else set()
            reached |= {definition.key for definition in self.follower.leads_to(route.code)}
            # Changing a password asks for the old one too, but you have to be logged in already.
            if _LOGIN_NAME.search(route.own_path) or not has_login_check(self.follower, route):
                yield Login(route.name, route.place, region, (route.code, *route.around))
        # Logins that aren't routes: Auth.js's authorize(), server actions, GraphQL resolvers.
        for path in self.code.paths:
            module = self.code.module(path)
            if not re.search(r"(?i)compare|verify|check_?p", module.bare):
                continue
            for function in [*module.definitions.values(), *module._inner.values()]:
                if function.kind != "function" or function.key in reached or not _LOGIN_NAME.search(function.name):
                    continue
                region = Region(module, function.start, function.end)
                if self.compares(region):
                    yield Login(f"{function.name}()", f"{function.name}() in {path}", region)


def _start(project: Project) -> tuple[LoginFinder, Outcome]:
    outcome = Outcome(problems=list(project.problems))
    finder = LoginFinder(project)
    for login in finder.logins:
        project.used.add(login.region.module.path)
        outcome.looked(login.place)
    if not finder.logins:
        outcome.note(_NO_LOGIN)
    return finder, outcome


def _shows_limit(follower: Follower, region: Region) -> bool:
    if _LIMIT.search(follower.own_text(region)):
        return True
    return any(_LIMIT.search(follower.own_text(Region(d.module, d.body if d.kind == "function" else d.start, d.end))) for d in follower.leads_to(region))


def check_limit(project: Project, rules: RuleBook) -> Outcome:
    """Is there any sign of a limit on login attempts?"""
    finder, outcome = _start(project)
    code, follower = project.code, project.follower
    if any(_APP_LIMIT.search(code.module(path).code) for path in code.paths):
        return outcome  # a limit for the whole app
    unlimited = [login for login in finder.logins if not any(_shows_limit(follower, region) for region in (login.region, *login.around))]
    limiting = [path for path in middleware_files(project) if _shows_limit(follower, Region(code.module(path), 0, len(code.module(path).code)))]
    if unlimited and limiting:
        project.used.update(limiting)
        outcome.gap(f"{limiting[0]} limits how often people can call some addresses. WAPT can't tell whether that includes {', '.join(sorted(x.name for x in unlimited))}.", *(x.place for x in unlimited))
        return outcome
    for login in unlimited:
        outcome.add(rules["SOURCE-005"], login.location, ("Login", login.name), subject=login.name, about=login.place, places=[login.place])
    return outcome


# -- timing -------------------------------------------------------------------------------


def _account_names(finder: LoginFinder, region: Region, opened: int) -> set[str]:
    """The names in a password comparison that hold the stored account, such as user in user.hash."""
    module = region.module
    names = set()
    for start, end in module.pieces(opened + 1, module.pairs[opened]):
        for match in DOTTED.finditer(module.bare, start, end):
            if match.group() in ("if", "else", "or", "and", "not", "in", "is", "new"):
                continue
            root = re.split(r"\??\.", match.group())[0]
            definition = finder.code.resolve(module, root) if root not in module._inner else None
            if not _TYPED.match(root) and not (definition and definition.kind != "function" and module.at_top(definition.start)):
                names.add(root)
    for _ in range(3):  # const stored = user?.hash; const user = rows[0]
        for bound, start, end in finder.follower._assignments(region):
            if bound & names and (source := re.match(rf"({NAME})(?![\w$])(?!\s*\()", module.bare[start:end])) and not _TYPED.match(source.group(1)):
                names.add(source.group(1))
    return names


def _absent(name: str) -> str:
    """A test that is true when there's no account."""
    n = rf"{re.escape(name)}(?:\??\.(?:rows|data|length|\w*(?:hash|password)\w*))?"
    empty = rf"{re.escape(name)}(?:\??\.rows)?\??\.length"
    return (
        rf"!\s*{n}(?![\w$(])|(?<![\w$.!]){n}\s*(?:===?|is)\s*(?:null|undefined|None)\b|\bnot\s+{n}(?![\w$(])|"
        rf"(?<![\w$.]){empty}\s*(?:===?\s*0|<\s*1)|\blen\({re.escape(name)}\)\s*(?:==\s*0|<\s*1)"
    )


def _present(name: str) -> str:
    n = rf"{re.escape(name)}(?:\??\.(?:rows|length|\w*(?:hash|password)\w*))?"
    return rf"(?<![\w$.!]){n}(?:\s*(?:!==?|is\s+not)\s*(?:null|undefined|None)\b|\s*>\s*0)?"


def _skip(finder: LoginFinder, region: Region, steps: int = 3) -> tuple[Module, int] | None:
    """Where a login gives up before comparing the password, because there's no such account."""
    module, bare = region.module, region.module.bare
    compares = finder.compares(region)
    hashes = [opened for opened, _ in compares]
    hashes += [m.start() for m in re.compile(r"(?i)\b(?:hash|hashSync|hash_password|hashPassword|hashpw|generate_password_hash|dummy_verify)\s*\(").finditer(bare, region.start, region.end)]
    for opened, helper in compares:
        for name in sorted(_account_names(finder, region, opened)):
            absent, present = re.compile(_absent(name)), re.compile(_present(name))
            for start, end, body, last in ifs(module, region.start, region.end):
                if start > opened:
                    break
                if last < opened and end < opened and (test := absent.search(bare, start, end)):
                    alone = "&&" not in bare[start:end] and not re.search(r"\band\b", bare[start:end])
                    if alone and _LEAVES.search(bare, body, last) and not any(body <= other < last for other in hashes):
                        return module, test.start()
                if body <= opened < last and present.search(bare, start, end) and not absent.search(bare, start, end):
                    otherwise = re.compile(r"[\s}]*(?:else\b)").match(bare, last)
                    if not otherwise or not any(last <= other for other in hashes):
                        return module, start
            # if (!user || !(await compare(...))), user && compare(...), user ? compare(...) : false
            statement = max(region.start, opened - 300)
            joined = re.compile(rf"(?:{absent.pattern})\s*\)?\s*(?:\|\||\bor\b)|{present.pattern}\s*\)?\s*(?:&&|\band\b|\?(?![.?]))")
            for test in joined.finditer(bare, statement, opened):
                if not re.search(r"[;{}]|\n\s*\n", bare[test.end() : opened]) and (not module.python or "\n" not in bare[test.end() : opened] or "(" in bare[test.start() - 9 : opened]):
                    if not any(test.end() < other < opened for other in hashes if other != opened):
                        return module, test.start()
        if helper and steps and (inside := _skip(finder, Region(helper.module, helper.body, helper.end), steps - 1)):
            return inside
    return None


def check_timing(project: Project, rules: RuleBook) -> Outcome:
    """Does the login skip the slow part when nobody has that email?"""
    finder, outcome = _start(project)
    for login in finder.logins:
        if found := _skip(finder, login.region):
            module, position = found
            project.used.add(module.path)
            shown = " ".join(module.code[position : module.code.find("\n", position)].split())
            outcome.add(
                rules["SOURCE-008"], f"{module.path}:{module.line(position)}", ("Login", login.name), ("Gives up early at", shown[:120]),
                subject=login.name, about=login.place, places=[login.place],
            )  # fmt: skip
    return outcome


# -- cookies ------------------------------------------------------------------------------

_LOGIN_COOKIE = re.compile(r"(?i)sess|(?:^|[._-])sid$|auth|token|jwt|login|remember|identity|credential")
_NOT_LOGIN_COOKIE = re.compile(r"(?i)csrf|xsrf|state|verifier|nonce|pkce")
_SET_COOKIE = re.compile(rf"(?:\.\s{{0,9}}(cookie|setCookie|set_cookie)|(?<![\w$.])(setCookie|serialize)|((?:{NAME}\.)?cookies\(\s*\)\s*\)?|\bcookies|\b[\w$]*[cC]ookie(?:Store|Jar|s)?)\s{{0,9}}\.\s{{0,9}}(?:set|serialize))\s{{0,9}}\(")
_SESSION_CALL = re.compile(r"(?<![\w$.])(session|cookieSession|expressSession)\s{0,9}\(")
_HEADER = re.compile(r"""(?i)["'`]set-cookie["'`]\s{0,9}[,:]\s{0,9}(?:\[\s{0,9})?(["'`])([\w.-]{1,80})=((?:(?!\1)[^\\]|\\.){0,1000})""")
_FLAGS = ("HttpOnly", "SameSite", "Secure")


def _missing(settings: Settings, defaults: tuple[str, ...] = ()) -> list[str]:
    names = {
        "HttpOnly": ("httpOnly", "httponly", "http_only", "HttpOnly"),
        "SameSite": ("sameSite", "samesite", "same_site", "SameSite"),
        "Secure": ("secure", "https_only", "Secure"),
    }
    return [flag for flag in _FLAGS if settings.off(*names[flag]) and not (flag in defaults and not any(name in settings for name in names[flag]))]


def _cookies(project: Project) -> Iterator[tuple[Module, int, str, Settings, tuple[str, ...]]]:
    """Every login cookie the code makes, as (file, position, name, its settings, flags that are on by default)."""
    reader = Reader(project.code)
    for path in project.code.paths:
        module = project.code.module(path)
        for match in _SET_COOKIE.finditer(module.bare):
            opened = match.end() - 1
            if opened not in module.pairs or module.bare[: match.start()].endswith("function "):
                continue
            if module.python:
                settings, others = reader.keywords(module, opened)
                name = reader.text(module, *others[0]) if others else settings.get("key", "")
                value = reader.text(module, *others[1]) if len(others) > 1 else settings.get("value", "")
                name = reader.text(module, module.code.find(name, opened), module.code.find(name, opened) + len(name)) if name else ""
                # FastAPI and Starlette use SameSite=Lax unless told otherwise. Flask doesn't.
                defaults = ("SameSite",) if re.search(r"(?m)^\s*(?:from|import)\s+(?:fastapi|starlette)", module.code) else ()
            else:
                pieces = module.pieces(opened + 1, module.pairs[opened])
                if match.group(2) == "setCookie":
                    pieces = pieces[1:]  # Hono's setCookie(c, name, value, settings)
                if match.group(2) == "serialize" and not (module.imports.get("serialize") and "cookie" in module.imports["serialize"].source):
                    continue
                if len(pieces) == 1 and module.code[pieces[0][0] : pieces[0][1]].strip().startswith("{"):
                    settings = reader.object(module, *pieces[0])
                    name, value = settings.get("name", ""), settings.get("value", "")
                elif len(pieces) >= 2:
                    name, value = reader.text(module, *pieces[0]), reader.text(module, *pieces[1])
                    settings = reader.object(module, *pieces[2]) if len(pieces) > 2 else Settings()
                else:
                    continue
                defaults = ()
            quoted = re.fullmatch(r"""[bf]?["'`]([^"'`]*)["'`](?:\s+as\s+const)?""", name.strip())
            name = quoted.group(1) if quoted else name.rpartition(".")[2]
            removed = re.fullmatch(r"""["'`]{2}""", value.strip()) or re.fullmatch(r"0|-1", str(settings.get("maxAge", settings.get("max_age", ""))))
            if not removed and _LOGIN_COOKIE.search(name) and not _NOT_LOGIN_COOKIE.search(name):
                yield module, match.start(), name, settings, defaults
        for match in _HEADER.finditer(module.code):
            name, rest = match.group(2), match.group(3)
            if _LOGIN_COOKIE.search(name) and not _NOT_LOGIN_COOKIE.search(name) and not re.search(r"(?i)max-age=0\b", rest):
                settings = Settings()
                for part in rest.split(";")[1:]:
                    key, _, value = part.strip().partition("=")
                    settings[{"httponly": "HttpOnly", "samesite": "SameSite", "secure": "Secure"}.get(key.lower(), key)] = value or "true"
                settings.unknown = "${" in re.sub(r"^[^;]*", "", rest)
                yield module, match.start(), name, settings, ()
        yield from _framework_sessions(project, reader, module)


def _framework_sessions(project: Project, reader: Reader, module: Module) -> Iterator[tuple]:
    if module.python:
        for match in re.finditer(r"\b(?:add_middleware|Middleware)\s{0,9}\(\s{0,99}SessionMiddleware\b", module.bare):
            settings, _ = reader.keywords(module, module.bare.find("(", match.start()))
            yield module, match.start(), "session", settings, ("HttpOnly", "SameSite")
        origin = module.imports.get("session")
        used = re.search(r"(?m)(?<![\w.])session(?:\[[^\]\n]*\]\s*=(?!=)|\.(?:update|setdefault)\()", module.bare)
        if origin and origin.source == "flask" and used:
            settings = Settings()
            everything = "\n".join(project.code.module(path).code for path in project.code.paths if path.endswith(".py"))
            for key, flag in (("SESSION_COOKIE_HTTPONLY", "HttpOnly"), ("SESSION_COOKIE_SAMESITE", "SameSite"), ("SESSION_COOKIE_SECURE", "Secure")):
                if found := re.search(rf"{key}[\"']?\]?\s*[=:]\s*([^,\n)}}]{{1,80}})", everything):
                    settings[flag] = found.group(1)
            yield module, used.start(), "session", settings, ("HttpOnly",)
        return
    for match in _SESSION_CALL.finditer(module.bare):
        opened = match.end() - 1
        origin = module.imports.get(match.group(1))
        pieces = module.pieces(opened + 1, module.pairs.get(opened, opened + 1))
        if len(pieces) != 1 or (origin and not re.search(r"(?:express|cookie|koa|fastify)-?/?session", origin.source)) or project.code.resolve(module, match.group(1)):
            continue
        settings = reader.object(module, *pieces[0])
        if not origin and "secret" not in settings:
            continue
        if "cookie" in settings:
            start = module.code.find("cookie", pieces[0][0])
            inner = re.compile(r"cookie\s*:\s*").match(module.code, start)
            cookie = reader.object(module, inner.end(), next((b for a, b in module.pieces(module.bare.find("{", pieces[0][0]) + 1, pieces[0][1] - 1) if a <= start < b), pieces[0][1])) if inner else settings
            cookie.unknown = cookie.unknown or settings.unknown
            settings = cookie
        yield module, match.start(), "session", settings, ("HttpOnly",)


def check_cookies(project: Project, rules: RuleBook) -> Outcome:
    """Are login cookies made with their safety settings?"""
    outcome = Outcome(problems=list(project.problems))
    for module, position, name, settings, defaults in _cookies(project):
        project.used.add(module.path)
        about = f"{name} in {module.path}"
        missing = _missing(settings, defaults)
        if missing and settings.unknown:
            outcome.gap(f"Some settings of the login cookie {name} in {module.path} come from code that WAPT couldn't follow.")
            continue
        outcome.looked(about)
        if missing:
            outcome.add(
                rules["SOURCE-006"], f"{module.path}:{module.line(position)}", ("Cookie", name), ("Not set", ", ".join(missing)),
                subject=name, about=about, places=[about],
            )  # fmt: skip
    if not outcome.looked_at and not outcome.gaps:
        outcome.note("WAPT found no code that makes a login cookie. A login service or its library may make it for you.")
    return outcome
