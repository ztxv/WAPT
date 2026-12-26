"""Private files that were published by mistake.

Many apps answer every address with a normal page and status 200, so a status code alone
proves nothing. Each file here has a test for its content, and only a match is reported.
Only the first part of a file is read: enough to recognise it, not to copy it.
"""

from __future__ import annotations

import re

from wapt.checks import Context
from wapt.client import Response
from wapt.errors import FetchError, RequestLimitError, ScopeError, SkippedPageError
from wapt.models import Outcome
from wapt.skip import not_opened
from wapt.urls import Url

PEEK_BYTES = 16_384
MAP_PEEK_BYTES = 65_536
_SETTING = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.]*)\s*=")
_MAP_COMMENT = re.compile(r"(?m)^\s*(?://|/\*)[#@]\s*sourceMappingURL=(\S+)")


def env_evidence(text: str) -> str | None:
    """List a .env file's setting names, never their values."""
    if text.lstrip().startswith(("<", "{")):
        return None
    lines = [line for line in text.splitlines() if line.strip() and not line.lstrip().startswith("#")]
    names = [match.group(1) for line in lines if (match := _SETTING.match(line))]
    if not names or len(names) * 2 < len(lines):
        return None
    unique = list(dict.fromkeys(names))
    more = f" and {len(unique) - 15} more" if len(unique) > 15 else ""
    return f"Settings found (values hidden): {', '.join(unique[:15])}{more}"


def git_evidence(text: str) -> str | None:
    line = text.strip()
    if re.fullmatch(r"ref: refs/[\w./-]{1,200}|[0-9a-f]{40}|[0-9a-f]{64}", line):
        return f"File content: {line}"
    return None


def database_evidence(text: str) -> str | None:
    if text.startswith("SQLite format 3\x00"):
        return "The file starts with the SQLite database signature."
    if not text.lstrip().startswith("<") and re.search(
        r"(?im)^\s*(?:-- .*(?:dump|backup)|CREATE TABLE\s|INSERT INTO\s|PRAGMA foreign_keys)", text
    ):
        return "The file contains SQL commands from a database backup. Its contents aren't shown here."
    return None


_PRIVATE = (
    (re.compile(r"-----BEGIN (?:[A-Z0-9]{1,12} ){0,3}PRIVATE KEY(?: BLOCK)?-----"), "a private key"),
    (re.compile(r"(?m)^\s*aws_secret_access_key\s*=\s*\S"), "an AWS login"),
    (re.compile(r"(?m)^\s*(?://[\w./:-]{1,200}:)?_(?:authToken|password|auth)\s*=\s*\S"), "an npm login"),
    (re.compile(r"(?m)^[\w.@-]{1,64}:(?:\$(?:apr1|2[aby]|5|6)\$|\{SHA\})\S"), "user names with their password hashes"),
)


def private_evidence(text: str) -> str | None:
    """Say what kind of login or key a file holds, and never show any of it."""
    if text.lstrip().startswith(("<", "{")):
        return None
    kind = next((name for pattern, name in _PRIVATE if pattern.search(text)), None)
    return f"The file contains {kind}. Its contents aren't shown here." if kind else None


def git_config_evidence(text: str) -> str | None:
    if re.match(r"\s*\[core\]\s", text) and "repositoryformatversion" in text:
        return "The file is a Git settings file. Its contents aren't shown here."
    return None


FILES = (
    ("/.env", "FILES-001", env_evidence),
    ("/.env.local", "FILES-001", env_evidence),
    ("/.env.production", "FILES-001", env_evidence),
    ("/.git/HEAD", "FILES-002", git_evidence),
    ("/backup.sql", "FILES-003", database_evidence),
    ("/dump.sql", "FILES-003", database_evidence),
    ("/database.sqlite", "FILES-003", database_evidence),
    ("/db.sqlite3", "FILES-003", database_evidence),
)
# A deep scan tries these as well.
MORE_FILES = (
    ("/.env.development", "FILES-001", env_evidence),
    ("/.env.staging", "FILES-001", env_evidence),
    ("/.env.test", "FILES-001", env_evidence),
    ("/.env.backup", "FILES-001", env_evidence),
    ("/.env.bak", "FILES-001", env_evidence),
    ("/.env.old", "FILES-001", env_evidence),
    ("/.env.save", "FILES-001", env_evidence),
    ("/api/.env", "FILES-001", env_evidence),
    ("/backend/.env", "FILES-001", env_evidence),
    ("/server/.env", "FILES-001", env_evidence),
    ("/.git/config", "FILES-002", git_config_evidence),
    ("/database.sql", "FILES-003", database_evidence),
    ("/db.sql", "FILES-003", database_evidence),
    ("/data.sql", "FILES-003", database_evidence),
    ("/database.db", "FILES-003", database_evidence),
    ("/data.db", "FILES-003", database_evidence),
    ("/app.db", "FILES-003", database_evidence),
    ("/dev.db", "FILES-003", database_evidence),
    ("/db.sqlite", "FILES-003", database_evidence),
    ("/prisma/dev.db", "FILES-003", database_evidence),
    ("/instance/app.db", "FILES-003", database_evidence),
    ("/.npmrc", "FILES-005", private_evidence),
    ("/.aws/credentials", "FILES-005", private_evidence),
    ("/.htpasswd", "FILES-005", private_evidence),
    ("/id_rsa", "FILES-005", private_evidence),
    ("/.ssh/id_rsa", "FILES-005", private_evidence),
    ("/server.key", "FILES-005", private_evidence),
    ("/private.key", "FILES-005", private_evidence),
    ("/key.pem", "FILES-005", private_evidence),
)


def _peek(context: Context, url: Url, limit: int, outcome: Outcome) -> str | None:
    """Return the start of a file, or None if it isn't there. Trouble is recorded as a problem."""
    try:
        # Redirects aren't followed: a file that sends you elsewhere isn't being served here.
        reply: Response = context.client.fetch(url, follow=False, max_bytes=limit)
    except (FetchError, RequestLimitError) as error:
        outcome.problem(f"{url.path}: {error}")
        return None
    except SkippedPageError:
        outcome.gap(not_opened([url.path]))
        return None
    except ScopeError:
        return None
    if reply.status == 429 or reply.status >= 500:
        outcome.problem(f"{url.path}: the site answered with an error (status {reply.status}).")
        return None
    outcome.looked(url.path)
    return reply.text if reply.status in (200, 206) else None


def _source_map(context: Context, script: Response, outcome: Outcome) -> str | None:
    """Return where a script's source map can be read, if it can."""
    comments = _MAP_COMMENT.findall(script.text)
    reference = script.header("SourceMap") or (comments[-1] if comments else None)
    if reference and reference.startswith("data:"):
        return f"{script.url.display} (built into the script)"
    # Some builds remove the comment but still publish the map next to the script.
    try:
        url = script.url.join(reference) if reference else script.url.with_path(script.url.path + ".map")
    except ScopeError:
        return None
    if url.origin != script.url.origin:
        return None
    text = _peek(context, url, MAP_PEEK_BYTES, outcome)
    if text and text.lstrip(")]}'\n ").startswith("{") and re.search(r'"version"\s*:\s*3\b', text) and re.search(
        r'"(?:mappings|sources|sections)"\s*:', text
    ):
        return url.display
    return None


def run(context: Context) -> Outcome:
    outcome = Outcome(problems=list(context.site.script_problems))
    files = FILES + MORE_FILES if context.more_files else FILES
    for path, rule_id, evidence_in in files:
        url = context.site.base.with_path(path)
        text = _peek(context, url, PEEK_BYTES, outcome)
        evidence = evidence_in(text) if text else None
        if evidence:
            outcome.add(context.rules[rule_id], url.display, ("What was there", evidence), about=path, places=[path])

    maps = sorted({place for script in context.site.scripts if (place := _source_map(context, script, outcome))})
    if maps:
        more = f"\nand {len(maps) - 10} more" if len(maps) > 10 else ""
        outcome.add(context.rules["FILES-004"], maps[0], ("Source maps found", "\n".join(maps[:10]) + more), places=maps)
    outcome.note(f"WAPT tried {len(files)} common names. A private file with another name or in another folder wouldn't be noticed.")
    return outcome
