"""Supabase tables that no SQL file protects with row-level security."""

from __future__ import annotations

import re

from wapt.models import Outcome
from wapt.rulebook import RuleBook
from wapt.source.project import Project, without_comments

_NAME = r'((?:"[^"\n]+"|\w+)(?:\s*\.\s*(?:"[^"\n]+"|\w+))?)'
_STATEMENT = re.compile(
    rf"(?i)\bcreate\s+table\s+(?:if\s+not\s+exists\s+)?{_NAME}"
    rf"|\balter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?{_NAME}\s+(enable|disable)\s+row\s+level\s+security"
    rf"|\bdrop\s+table\s+(?:if\s+exists\s+)?{_NAME}"
)


def _table(name: str) -> str | None:
    """Return the table's name if it's in the public schema, which is the one browsers can reach."""
    parts = [part.strip().strip('"').lower() for part in name.split(".")]
    if len(parts) == 2 and parts[0] != "public":
        return None
    return parts[-1]


def uses_supabase(project: Project) -> bool:
    return any(
        path.startswith("supabase/")
        or "/supabase/" in path
        or (path.endswith("package.json") and "@supabase/" in text)
        or (path.endswith(".sql") and "auth.uid()" in text)
        for path, text in project.files.items()
    )


def check(project: Project, rules: RuleBook) -> Outcome:
    outcome = Outcome(problems=list(project.problems))
    sql = {path: text for path, text in sorted(project.files.items()) if path.endswith(".sql")}
    if not uses_supabase(project):
        outcome.skipped = "This doesn't look like a Supabase project, so browsers don't reach the database directly."
        return outcome
    if not sql:
        outcome.problem("This looks like a Supabase project, but there are no SQL files to read. Check the tables in the Supabase dashboard.")
        return outcome

    created: dict[str, str] = {}  # table -> where it's created
    protected: dict[str, bool] = {}
    for path, text in sql.items():  # in name order, which is the order migrations run in
        project.used.add(path)
        text = without_comments(path, text)
        for match in _STATEMENT.finditer(text):
            create, alter, switch, drop = match.groups()
            table = _table(create or alter or drop)
            if table is None:
                continue
            if create:
                created.setdefault(table, f"{path}:{text.count(chr(10), 0, match.start()) + 1}")
                protected.setdefault(table, False)
            elif alter:
                protected[table] = switch.lower() == "enable"
            else:
                created.pop(table, None)
                protected.pop(table, None)
    for table, place in created.items():
        outcome.looked(table)
        if not protected.get(table):
            outcome.add(rules["SOURCE-003"], place, ("Table", table), subject=table, about=table, places=[table])
    if not created:
        outcome.note("The SQL files don't create any tables in the public schema.")
    return outcome
