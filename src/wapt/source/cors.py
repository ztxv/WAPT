"""CORS settings that let any website use the API with the visitor's login."""

from __future__ import annotations

import re
from collections.abc import Iterator

from wapt.models import Outcome
from wapt.rulebook import RuleBook
from wapt.source.code import Module
from wapt.source.project import Project
from wapt.source.settings import Reader

_JS_CALL = re.compile(r"(?<![\w$.])(?:cors|fastifyCors)\s{0,9}\(|\.enableCors\s{0,9}\(|\.register\s{0,9}\(\s{0,99}(?:cors|fastifyCors)\b")
_PY_CALL = re.compile(r"\b(?:add_middleware|Middleware)\s{0,9}\(\s{0,99}CORSMiddleware\b|(?<![\w.])CORS\s{0,9}\(|@cross_origin\s{0,9}\(")
_HEADER = re.compile(r"""(?i)["'`]access-control-allow-origin["'`]\s{0,9}(?:[,:]|\]\s{0,9}=)\s{0,9}(?:value\s{0,9}:\s{0,9})?""")
_CREDENTIALS = re.compile(r"""(?i)["'`]access-control-allow-credentials["'`]\s{0,9}(?:[,:]|\]\s{0,9}=)\s{0,9}(?:value\s{0,9}:\s{0,9})?["'`]?true""")
_CHECKS_ORIGIN = re.compile(r"(?i)includes\(|\.has\(|\.test\(|===|!==|==|\bin\s+[\w.]*(?:allow|origin)|indexOf\(|endsWith\(|startsWith\(|match\(")
_FROM_VISITOR = re.compile(r"""(?i)headers\??\.origin\b|headers(?:\(\))?\??\.get\(\s*["'`]origin|header\(\s*["'`]origin|headers\[\s*["'`]origin|\.get\(\s*["'`]origin""")
_ANY = re.compile(r"""^\s*[\[(]?\s*["'`]\*["'`]\s*,?\s*[\])]?\s*$""")
_ANY_PATTERN = re.compile(r"""^r?["']\^?(?:https\?://)?\(?\.[*+]\)?\$?["']$""")


def _on(value: str) -> bool:
    return bool(re.fullmatch(r"""(?i)["'`]?true["'`]?""", value.strip()))


def _any_origin(value: str) -> bool:
    value = value.strip()
    if _on(value) or _ANY.match(value):
        return True
    if "=>" not in value and "function" not in value:
        return False
    if _CHECKS_ORIGIN.search(value):
        return False
    # origin => origin, or (origin, done) => done(null, true)
    return bool(re.search(r"null\s*,\s*(?:true|origin)\b|=>\s*\(?\s*(?:origin|o)\b\s*\)?\s*(?:\|\||\?\?|$)|\breturn\s+(?:origin|true)\b|=>\s*true\b", value))


def _settings(project: Project) -> Iterator[tuple[Module, int, str | None]]:
    """Every CORS setting, as (file, position, what makes it too open)."""
    reader = Reader(project.code)
    for path in project.code.paths:
        module = project.code.module(path)
        for match in (_PY_CALL if module.python else _JS_CALL).finditer(module.bare):
            opened = module.bare.find("(", match.start())
            if opened not in module.pairs:
                continue
            if module.python:
                settings, _ = reader.keywords(module, opened)
                flask = "CORSMiddleware" not in match.group()
                text = module.code[opened : module.pairs[opened]]
                origins = settings.get("origins" if flask else "allow_origins", "")
                if re.fullmatch(r"[\w.]+", origins):
                    at = module.code.find(origins, module.code.find("origins", opened) + 7)
                    origins = reader.text(module, at, at + len(origins))
                credentials = _on(settings.get("supports_credentials" if flask else "allow_credentials", ""))
                open_to_all = bool(_ANY.match(origins) or _ANY_PATTERN.match(settings.get("allow_origin_regex", "")))
                if flask and not origins:
                    inside = re.search(r"[\"']origins[\"']\s*:\s*([^,}]{1,200})", text)
                    open_to_all = bool(_ANY.match(inside.group(1))) if inside else True
            else:
                pieces = module.pieces(opened + 1, module.pairs[opened])
                if ".register" in match.group():
                    pieces = pieces[1:]
                settings = reader.object(module, *pieces[0]) if pieces else {}
                origins = settings.get("origin", "true" if ".register" in match.group() else '"*"')
                if re.fullmatch(r"[\w$]+", origins) and not _on(origins) and (found := reader.local(module, origins, opened)):
                    origins = found[0].code[found[1] : found[2]]
                open_to_all, credentials = _any_origin(origins), _on(settings.get("credentials", ""))
            shown = " ".join(module.code[match.start() : module.pairs[opened] + 1].split())
            yield module, match.start(), shown if open_to_all and credentials else None
        for match in _HEADER.finditer(module.code):
            end = module.expression_end(match.end())
            value = reader.text(module, match.end(), end) if module.bare[match.end() : match.end() + 1] not in "\"'`" else module.code[match.end() : end]
            around = module.code[max(0, match.start() - 700) : end + 700]
            open_to_all = bool(_FROM_VISITOR.search(value) and not _CHECKS_ORIGIN.search(around)) or bool(re.match(r"""["'`]\*["'`]""", value))
            shown = " ".join(module.code[match.start() : end].split())
            yield module, match.start(), shown if open_to_all and _CREDENTIALS.search(around) else None


def check(project: Project, rules: RuleBook) -> Outcome:
    outcome = Outcome(problems=list(project.problems))
    for module, position, too_open in _settings(project):
        place = f"CORS settings in {module.path}"
        project.used.add(module.path)
        outcome.looked(place)
        if too_open:
            outcome.add(
                rules["SOURCE-007"], f"{module.path}:{module.line(position)}", ("Setting", too_open[:200]), subject=module.path, about=place, places=[place]
            )
    if not outcome.looked_at:
        outcome.note("WAPT found no CORS settings in the code. Without any, browsers don't let other websites read your answers.")
    return outcome
