"""Can a stranger read the site's Supabase or Firebase database?

It asks what any visitor's browser could ask, with the public key from the site's own code. Only counts and names come
back: databases.py lists the questions. Nothing that is stored in a table is read, and nothing is ever changed.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Sized

from wapt.checks import Context
from wapt.client import Response
from wapt.databases import MOST_DOCUMENTS, NO_FIELDS, PRIVATE_NAME, find_databases
from wapt.errors import FetchError, RequestLimitError, ScopeError
from wapt.models import Outcome
from wapt.urls import parse_url

MAX_TABLES = 25
PRIVATE_COLUMNS = ("email", "phone", "password")  # tried one by one if the database doesn't list its columns
_PRIVATE_COLUMN = re.compile(
    r"(?i)(?:.*_)?(?:e_?mail(?:_address)?|phone(?:_number)?|(?:password|passwd)(?:_hash)?|ssn|birth_?date|date_of_birth|dob|iban|card_number|"
    r"api_key|access_token|refresh_token)"
)
# A name in Firebase can be anything, such as a person's id. Only plain words are shown.
_PLAIN_WORD = re.compile(r"[A-Za-z][A-Za-z_-]{1,39}")


_ANSWERS = (200, 206, 401, 403)  # it's there, whether or not a stranger may read it


def _ask(context: Context, address: str, outcome: Outcome, *, method: str = "GET", key: str | None = None, count: bool = False) -> Response | None:
    headers = ({"apikey": key} if key else {}) | ({"Prefer": "count=estimated"} if count else {})
    url = parse_url(address)
    try:
        reply = context.client.ask_database(url, method=method, headers=headers)
    except (FetchError, RequestLimitError, ScopeError) as error:
        outcome.problem(error)
        return None
    if reply.status == 429 or reply.status >= 500:
        outcome.problem(f"{url.display}: the database answered with an error (status {reply.status}).")
        return None
    return reply


def _json(reply: Response | None) -> dict:
    try:
        data = json.loads(reply.body) if reply and reply.status == 200 else {}
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


def _rows(reply: Response | None) -> int | None:
    """How many rows a visitor can read, from a header such as "Content-Range: 0-0/3573". None if they may not."""
    match = re.fullmatch(r"(?:\d+-\d+|\*)/(\d+)", (reply.header("Content-Range") or "").strip()) if reply and reply.status in (200, 206) else None
    return int(match.group(1)) if match else None


def _amount(rows: int) -> str:
    return f"about {rows:,}" if rows > 1000 else f"{rows}"  # above 1,000 the database estimates


def _supabase(context: Context, base: str, key: str, names: list[str], outcome: Outcome) -> None:
    host = parse_url(base).host
    if (welcome := _ask(context, f"{base}/auth/v1/settings", outcome, key=key)) is None:
        return
    if welcome.status in (401, 403):
        outcome.gap(f"{host} doesn't accept the public key from your site's code, so its tables weren't tried.")
        return
    # Older and self-hosted projects list their tables and columns here. Newer ones refuse.
    listed = _json(_ask(context, f"{base}/rest/v1/", outcome, key=key)).get("definitions")
    columns = {
        name: list(table.get("properties") or {}) for name, table in listed.items() if isinstance(table, dict) and re.fullmatch(r"\w{1,63}", name)
    } if isinstance(listed, dict) else {}  # fmt: skip
    if not columns:
        outcome.gap("The database doesn't list its tables, so only the ones named in your site's code were tried.")
    tables = sorted({*names, *columns})
    if len(tables) > MAX_TABLES:
        outcome.gap(f"{len(tables)} tables were found. The first {MAX_TABLES} were tried.")

    open_tables: list[tuple[str, int]] = []
    for table in tables[:MAX_TABLES]:

        def count(column: str, table: str = table) -> int | None:
            wanted = f"select={column}" + (f"&{column}=not.is.null" if column != "*" else "")
            return _rows(_ask(context, f"{base}/rest/v1/{table}?{wanted}&limit=1", outcome, method="HEAD", key=key, count=True))

        reply = _ask(context, f"{base}/rest/v1/{table}?select=*&limit=1", outcome, method="HEAD", key=key, count=True)
        if reply is None:
            continue
        if reply.status not in _ANSWERS:
            continue  # most often a word in the code that isn't a table
        outcome.looked(table)
        rows = _rows(reply)
        if not rows:
            continue
        candidates = [c for c in columns[table] if _PRIVATE_COLUMN.fullmatch(c)][:6] if table in columns else PRIVATE_COLUMNS
        filled = {column: number for column in candidates if (number := count(column))}
        if filled:
            shown = "\n".join(f"{_amount(number)} with something in {column}" for column, number in filled.items())
            outcome.add(
                context.rules["DATABASE-001"], base, ("Table", table), ("Rows anyone can read", f"{_amount(rows)}\n{shown}"),
                about=table, subject=table, places=[table],
            )  # fmt: skip
        elif PRIVATE_NAME.fullmatch(table):
            _private_name(context, base, table, _amount(rows), outcome)
        else:
            open_tables.append((table, rows))
    _public(context, base, [(name, _amount(rows)) for name, rows in open_tables], outcome)


def _private_name(context: Context, base: str, name: str, amount: str, outcome: Outcome) -> None:
    outcome.add(
        context.rules["DATABASE-002"], base, ("Table", name), ("Rows anyone can read", amount), about=name, subject=name, places=[name]
    )  # fmt: skip


def _public(context: Context, base: str, tables: list[tuple[str, str]], outcome: Outcome) -> None:
    if tables:
        shown = "\n".join(f"{name}: {amount}" for name, amount in tables)
        outcome.add(context.rules["DATABASE-003"], base, ("Tables and rows anyone can read", shown), about=base, places=[n for n, _ in tables])


def _realtime(context: Context, base: str, names: list[str], outcome: Outcome) -> None:
    root = "the whole database"
    top = _ask(context, f"{base}/.json?shallow=true", outcome)
    if top is None:
        return
    outcome.looked(root)
    if entries := _json(top):  # an object: its names, each with the value true
        plain = sorted(name for name in entries if _PLAIN_WORD.fullmatch(name) and (name in names or PRIVATE_NAME.fullmatch(name)))
        other = len(entries) - len(plain)
        shown = "\n".join([*plain[:20], *([f"{other} more, not named here because names can be private too"] if other else [])])
        outcome.add(context.rules["DATABASE-004"], base, ("At the top of the database", shown), about=base, places=[root])
        return
    _each(context, base, names[:MAX_TABLES], outcome, lambda name: f"{base}/{name}.json?shallow=true", lambda data: data)


def _firestore(context: Context, project: str, names: list[str], outcome: Outcome) -> None:
    base = f"https://firestore.googleapis.com/v1/projects/{project}/databases/(default)/documents"
    query = f"pageSize={MOST_DOCUMENTS}&mask.fieldPaths={NO_FIELDS}"
    _each(context, base, names[:MAX_TABLES], outcome, lambda name: f"{base}/{name}?{query}", lambda data: data.get("documents") or [])


def _each(context: Context, base: str, names: list[str], outcome: Outcome, address: Callable[[str], str], entries: Callable[[dict], Sized]) -> None:
    """Firebase: try each name from the code. Fields can't be tried without reading them, so only names can be judged."""
    public = []
    for name in names:
        reply = _ask(context, address(name), outcome)
        if reply is None or reply.status not in _ANSWERS:
            continue
        outcome.looked(name)
        number = len(entries(_json(reply)))
        amount = f"{number} or more" if number >= MOST_DOCUMENTS else str(number)
        if number and PRIVATE_NAME.fullmatch(name):
            _private_name(context, base, name, amount, outcome)
        elif number:
            public.append((name, amount))
    _public(context, base, public, outcome)


def run(context: Context) -> Outcome:
    site = context.site
    outcome = Outcome(problems=list(site.script_problems), gaps=site.page_gaps + site.script_gaps)
    texts = [page.response.text for page in site.pages] + [script.text for script in site.scripts]
    found = find_databases(texts, context.client.target)
    for place in found.elsewhere:
        outcome.gap(f"Your code uses {place}, which isn't on this computer. Scan the published site to check it.")
    if not (found.supabase or found.realtime or found.projects):
        if not found.elsewhere:
            outcome.note("No Supabase or Firebase database was found in the site's code. WAPT doesn't know other kinds.")
        return outcome
    for base, key in found.supabase.items():
        if key:
            _supabase(context, base, key, found.tables, outcome)
        else:
            outcome.gap(f"No public key for {parse_url(base).host} was found in the site's code, so its tables weren't tried.")
    for base in found.realtime:
        _realtime(context, base, found.collections, outcome)
    if (found.realtime or found.projects) and not found.collections:
        outcome.gap("Your site uses Firebase, but its code doesn't show what the collections are called, so they weren't tried.")
    for project in found.projects if found.collections else ():
        _firestore(context, project, found.collections, outcome)
    outcome.note(
        "WAPT asked as a visitor who isn't logged in, and only for names and counts. It doesn't try to change anything, so it can't "
        "say if strangers can add or delete rows, or what somebody who is logged in could see."
    )
    return outcome
