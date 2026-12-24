"""Installed package versions with known high or critical security holes.

Versions are compared with a dated list that ships with WAPT (rules/advisories.json), so this
works offline and always gives the same answer. tools/update_advisories.py refreshes the list.
"""

from __future__ import annotations

import json
import re
import tomllib

from wapt.models import Outcome
from wapt.rulebook import RULES_DIR, RuleBook
from wapt.source.project import Project

Version = tuple[tuple[int, ...], int, tuple]
_VERSION = re.compile(r"v?(\d+(?:\.\d+)*)(.*)")


def parse_version(text: str) -> Version | None:
    """Turn '15.2.0-canary.3' into something that sorts correctly. Pre-releases come before the release."""
    match = _VERSION.fullmatch(text.strip())
    if not match:
        return None
    numbers = [int(part) for part in match.group(1).split(".")]
    while len(numbers) > 1 and numbers[-1] == 0:
        numbers.pop()
    rest = match.group(2).split("+")[0]
    early = bool(re.match(r"-|\.?(?:a|b|rc|dev|alpha|beta)\d*", rest))
    parts = tuple((0, int(p), "") if p.isdigit() else (1, 0, p) for p in re.findall(r"\d+|[a-z]+", rest.lower()))
    return tuple(numbers), 0 if early else 1, parts


def is_affected(version: Version, ranges: list[list[str | None]]) -> bool:
    for start, fixed in ranges:
        low = parse_version(start or "0")
        high = parse_version(fixed) if fixed else None
        if low and low <= version and (fixed is None or (high and version < high)):
            return True
    return False


def first_safe_version(version: Version, advisories: list[dict]) -> str | None:
    """Return the lowest later version that none of these advisories affect."""
    fixes = {fixed for a in advisories for _, fixed in a["ranges"] if fixed}
    known = sorted((parsed, text) for text in fixes if (parsed := parse_version(text)) and parsed > version and parsed[1])
    return next((text for parsed, text in known if not any(is_affected(parsed, a["ranges"]) for a in advisories)), None)


def _from_package_lock(text: str) -> dict[str, str]:
    packages = json.loads(text).get("packages", {})
    found = {}
    for path, details in packages.items():
        # Only the top-level copy of each package, which is the one the project itself uses.
        if path.startswith("node_modules/") and path.count("node_modules/") == 1 and "version" in details:
            found[path.removeprefix("node_modules/")] = details["version"]
    return found


def _from_package_json(text: str) -> dict[str, str]:
    data = json.loads(text)
    wanted = {**data.get("devDependencies", {}), **data.get("dependencies", {})}
    return {name: v.lstrip("^~>= v") for name, v in wanted.items() if isinstance(v, str)}


def _from_requirements(text: str) -> dict[str, str]:
    """Packages without an exact version get an empty one, so the report can say they weren't compared."""
    line = r"(?m)^[ \t]*([A-Za-z0-9][\w.-]*)[ \t]*(?:\[[^\]\n]*\])?[ \t]*(?:===?[ \t]*([^\s;#,]+))?"
    return dict(re.findall(line, text))


def _from_python_lock(text: str) -> dict[str, str]:
    return {p["name"]: p["version"] for p in tomllib.loads(text).get("package", []) if "version" in p}


READERS = {
    "package-lock.json": ("npm", _from_package_lock),
    "package.json": ("npm", _from_package_json),
    "requirements.txt": ("PyPI", _from_requirements),
    "uv.lock": ("PyPI", _from_python_lock),
    "poetry.lock": ("PyPI", _from_python_lock),
}


def check(project: Project, rules: RuleBook) -> Outcome:
    outcome = Outcome(problems=list(project.problems))
    data = json.loads((RULES_DIR / "advisories.json").read_text(encoding="utf-8"))
    files = [path for path in project.files if path.rsplit("/", 1)[-1] in READERS]
    if not files:
        outcome.note("No package list was found (package-lock.json, package.json, requirements.txt, uv.lock or poetry.lock).")
        if project.others:
            outcome.gap(f"WAPT can't read {', '.join(project.others)}.")
        return outcome

    unlisted: set[str] = set()
    for path in files:
        folder, _, name = path.rpartition("/")
        lock = f"{folder}/package-lock.json" if folder else "package-lock.json"
        if name == "package.json" and lock in project.files:
            continue  # the lock file next to it has the exact versions
        ecosystem, read = READERS[name]
        project.used.add(path)
        try:
            installed = read(project.files[path])
        except (ValueError, AttributeError, TypeError, KeyError):
            outcome.problem(f"{path} could not be understood.")
            continue
        for package, text in sorted(installed.items()):
            version = parse_version(text)
            key = re.sub(r"[-_.]+", "-", package).lower() if ecosystem == "PyPI" else package
            advisories = data["packages"][ecosystem].get(key)
            if advisories is None:
                unlisted.add(package)
                continue
            if version is None:
                outcome.problem(f"{path} doesn't give an exact version of {package}, so it couldn't be compared.")
                continue
            place = f"{path}: {key}"
            outcome.looked(place)
            hits = [a for a in advisories if is_affected(version, a["ranges"])]
            if not hits:
                continue
            hits.sort(key=lambda a: (a["severity"] != "critical", a["id"]))
            listed = "\n".join(f"{a['id']} ({a['severity']}): {a['summary']}" for a in hits[:4])
            more = f"\nand {len(hits) - 4} more" if len(hits) > 4 else ""
            safe = first_safe_version(version, advisories)
            source = "the lowest version package.json allows" if name == "package.json" else "installed"
            outcome.add(
                rules["SOURCE-004"],
                path,
                ("Version", f"{package} {text} ({source})"),
                ("Known problems", listed + more),
                ("First version without them", safe or "None in WAPT's list. Look for a replacement or the maker's advice."),
                subject=f"{package} {text}",
                about=place,
                places=[place],
            )
    if unlisted:
        names = ", ".join(sorted(unlisted)[:15]) + (f" and {len(unlisted) - 15} more" if len(unlisted) > 15 else "")
        outcome.gap(f"{len(unlisted)} packages aren't on WAPT's built-in list, so they weren't compared: {names}.")
    if project.others:
        outcome.gap(f"WAPT can't read {', '.join(project.others)}, so it used package.json for JavaScript packages, which is less exact.")
    count = sum(len(names) for names in data["packages"].values())
    outcome.note(f"WAPT's built-in list covers {count} common packages and is from {data['updated']}. For a full and current check, use npm audit or pip-audit.")
    return outcome
