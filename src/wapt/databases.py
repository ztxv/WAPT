"""The Supabase and Firebase databases that a site's own code talks to, and the only questions WAPT may ask them.

`require_harmless` is the rule: every question gets back a count, a yes or no, or a list of names. None of them can return
what is stored in a table. authorization.py applies it to each request, so a check can't ask for more by mistake.
"""

from __future__ import annotations

import base64
import json
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from urllib.parse import parse_qsl

from wapt.errors import ScopeError
from wapt.patterns import JWT_ANON, find_keys
from wapt.urls import Url, parse_url

DATABASE_HEADERS = frozenset({"apikey", "Prefer"})
MOST_DOCUMENTS = 300
NO_FIELDS = "wapt_asks_for_no_fields"  # Firestore leaves out every field that isn't named, and nobody has one called this

_SUPABASE = re.compile(r"[a-z0-9]{20}\.supabase\.co")
_REALTIME = re.compile(r"[a-z0-9-]{1,80}\.(?:firebaseio\.com|[a-z0-9-]{1,40}\.firebasedatabase\.app)")
_FIRESTORE = "firestore.googleapis.com"
_TABLE = re.compile(r"/rest/v1/\w{1,63}")
_COLLECTION = re.compile(r"/v1/projects/[a-z0-9-]{4,40}/databases/\(default\)/documents/[\w-]{1,80}")
_COUNT_QUESTION = re.compile(r"select=(?:\*|\w{1,63})(?:&\w{1,63}=not\.is\.null)?&limit=1")


def is_local_supabase(url: Url) -> bool:
    """`supabase start` runs one on this computer, over plain HTTP and on its own port."""
    return url.is_local and url.path.startswith(("/rest/v1/", "/auth/v1/"))


def require_harmless(target: Url, url: Url, method: str, headers: Iterable[str]) -> None:
    """Refuse everything that isn't on the short list of questions."""
    refused = ScopeError(f"Refused: {url.display} isn't a question WAPT may ask a database.")
    if set(headers) - DATABASE_HEADERS:
        raise refused
    if url.is_local != target.is_local or (not url.is_local and (url.scheme, url.port) != ("https", 443)):
        raise ScopeError("Refused: a site on this computer may only lead to a database on this computer, and the other way around.")
    if _SUPABASE.fullmatch(url.host) or is_local_supabase(url):
        about = method == "GET" and url.path in ("/rest/v1/", "/auth/v1/settings") and not url.query  # names, and is the key valid?
        counting = method == "HEAD" and _TABLE.fullmatch(url.path) and _COUNT_QUESTION.fullmatch(url.query)
        if about or counting:
            return
    elif _REALTIME.fullmatch(url.host):
        if method == "GET" and re.fullmatch(r"/(?:[\w-]{1,80})?\.json", url.path) and url.query == "shallow=true":
            return
    elif url.host == _FIRESTORE and method == "GET" and _COLLECTION.fullmatch(url.path):
        if sorted(parse_qsl(url.query)) == [("mask.fieldPaths", NO_FIELDS), ("pageSize", str(MOST_DOCUMENTS))]:
            return
    raise refused


# -- finding them in the code ----------------------------------------------------------------


@dataclass
class Found:
    """What a site's code gives away. The keys are the public kind only, and are never written down."""

    supabase: dict[str, str | None] = field(default_factory=dict)  # address -> its public key, if the code has one
    tables: list[str] = field(default_factory=list)
    realtime: list[str] = field(default_factory=list)
    projects: list[str] = field(default_factory=list)  # Firebase projects
    collections: list[str] = field(default_factory=list)
    elsewhere: list[str] = field(default_factory=list)  # databases on the other side of the "this computer" line


_ADDRESS = re.compile(r"https?://[\w.-]{1,120}(?::\d{2,5})?")
# client.from("notes"), but not Array.from("abc") or storage.from("photos"), which is a folder of files.
_FROM = re.compile(r"""(?<!Array)(?<!Buffer)(?<!storage)(?<!String)(?<!Date)(?<!\d)\.from\(\s{0,9}["'`]([A-Za-z_]\w{0,62})["'`]\s{0,9}\)""")
_IN_FIREBASE = re.compile(
    r"""(?:(?<![\w$])(?:collection|doc|ref)\(\s{0,9}[\w$.]{1,60}(?:\(\))?\s{0,9},\s{0,9}|\.(?:collection|ref)\(\s{0,9})["'`]/?([A-Za-z_][\w-]{0,79})"""
)
# Build tools shorten collection(db, "users") to something like ke(q,"users"). Many other calls look like that too, so only
# names that sound private are taken from those.
_SHORTENED = re.compile(r"""(?<![\w$])[\w$]{1,3}\([\w$]{1,20}(?:\(\))?,["'`]([A-Za-z_][\w-]{0,79})["'`]""")
PRIVATE_NAME = re.compile(
    r"(?i)(?:.*_)?(?:users?|accounts?|customers?|clients|patients|employees|students|members|contacts|leads|orders|payments|invoices|"
    r"transactions|subscriptions|messages|chats|conversations|sessions|tokens|api_?keys|secrets|passwords|credentials|addresses|private)"
)
_PROJECT = re.compile(r"""projectId["']?\s{0,9}[:=]\s{0,9}["'`]([a-z0-9-]{4,40})["'`]""")
_FIREBASE_SIGN = re.compile(r"\.firebaseapp\.com|\.firebasestorage\.app|firestore\.googleapis\.com")


def _project_of(token: str) -> str | None:
    """Which Supabase project a public key belongs to. It says so itself."""
    payload = token.split(".")[1]
    try:
        project = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4))).get("ref")
    except (ValueError, AttributeError):
        return None
    return project if isinstance(project, str) else None


def find_databases(texts: list[str], target: Url) -> Found:
    found = Found()
    signed, plain = {}, []  # public keys: the ones that name their project, and the rest
    for text in texts:
        for match in find_keys(text):
            if match.kind is JWT_ANON:
                signed.setdefault(_project_of(match.value), match.value)
            elif match.kind.prefix == "sb_publishable_":
                plain.append(match.value)
    has_key = bool(signed or plain)

    hosted: list[str] = []
    for text in texts:
        for address in _ADDRESS.findall(text):
            try:
                url = parse_url(address.replace("://127.0.0.1", "://localhost").lower())
            except ScopeError:
                continue
            kept = found.realtime if _REALTIME.fullmatch(url.host) else hosted
            if _SUPABASE.fullmatch(url.host) or _REALTIME.fullmatch(url.host):
                if target.is_local:
                    found.elsewhere.append(url.host)
                else:
                    kept.append(f"https://{url.host}")
            elif url.is_local and target.is_local and url.port != target.port and has_key:
                hosted.append(url.origin)
        if _FIREBASE_SIGN.search(text):
            projects = _PROJECT.findall(text)
            if target.is_local:
                found.elsewhere += [f"{_FIRESTORE} ({project})" for project in projects]
            else:
                found.projects += projects
        found.tables += _FROM.findall(text)
        found.collections += _IN_FIREBASE.findall(text)
        found.collections += filter(PRIVATE_NAME.fullmatch, _SHORTENED.findall(text))

    hosted = sorted(set(hosted))
    for address in hosted:
        project = parse_url(address).host.split(".")[0]
        # A key that names its project only goes there. One that doesn't is only used if there's just one place it can belong.
        only = (plain or list(signed.values())) if len(hosted) == 1 and (plain or target.is_local) else []
        found.supabase[address] = signed.get(project) or next(iter(only), None)
    for name in ("tables", "realtime", "projects", "collections", "elsewhere"):
        setattr(found, name, sorted(set(getattr(found, name))))
    return found
