"""Reads a project folder, leaving out installed packages, built files and anything huge."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from functools import cached_property
from pathlib import Path

from wapt.errors import ConfigError
from wapt.source.code import Code
from wapt.source.follow import Follower
from wapt.source.routes import Route, RouteFinder

SKIP_FOLDERS = frozenset(
    "node_modules .git .next .nuxt .svelte-kit .vercel .netlify .output dist build out coverage vendor venv .venv env "
    "__pycache__ site-packages .tox .mypy_cache .pytest_cache tests test __tests__ e2e".split()
)
CODE = frozenset({".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".py"})
NAMED = frozenset({"package.json", "package-lock.json", "requirements.txt", "uv.lock", "poetry.lock"})
SEEN_ONLY = frozenset({"yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb"})
TEST_FILE = re.compile(r"(?:\.(?:test|spec|stories|d)\.[a-z]+$)|(?:^test_.*\.py$)|(?:_test\.py$)")
MAX_FILES = 5_000
MAX_CODE_BYTES = 500_000
MAX_LOCK_BYTES = 20_000_000


@dataclass
class Project:
    name: str
    files: dict[str, str]  # path inside the project, with forward slashes -> text
    others: list[str] = field(default_factory=list)  # lock files WAPT can't read
    problems: list[str] = field(default_factory=list)
    used: set[str] = field(default_factory=set)  # files that a check found something to look at in

    @cached_property
    def code(self) -> Code:
        return Code(self.files, CODE)

    @cached_property
    def routes(self) -> list[Route]:
        return RouteFinder(self.code).routes

    @cached_property
    def follower(self) -> Follower:
        return Follower(self.code)


def without_comments(path: str, text: str) -> str:
    """Blank out comments, so '// TODO: add auth' doesn't count as a login check. Keeps line numbers."""

    def blank(match: re.Match[str]) -> str:
        return "\n" * match.group().count("\n")

    if path.endswith(".py"):
        return re.sub(r"(?m)(?:^|(?<=\s))#.*$", "", text)
    if path.endswith(".sql"):
        return re.sub(r"--.*", "", re.sub(r"/\*[\s\S]*?\*/", blank, text))
    return re.sub(r"(?m)(?:^|(?<=[\s;{}(),]))//.*$", "", re.sub(r"/\*[\s\S]*?\*/", blank, text))


def read_project(folder: Path) -> Project:
    root = folder.resolve()
    if not root.is_dir():
        raise ConfigError(f"There is no folder at {root}.")
    project = Project(root.name or str(root), {})
    for current, folders, names in os.walk(root, followlinks=False):
        folders[:] = sorted(name for name in folders if name not in SKIP_FOLDERS)
        for name in sorted(names):
            path = Path(current, name)
            inside = path.relative_to(root).as_posix()
            if name in SEEN_ONLY:
                project.others.append(inside)
            ending = path.suffix.lower()
            wanted = name in NAMED or ending == ".sql" or (ending in CODE and not TEST_FILE.search(name))
            if not wanted or path.is_symlink():
                continue
            if len(project.files) >= MAX_FILES:
                project.problems.append(f"The project has more than {MAX_FILES} files, so the rest weren't read.")
                return project
            try:
                if path.stat().st_size > (MAX_LOCK_BYTES if name in NAMED else MAX_CODE_BYTES):
                    project.problems.append(f"{inside} is too large to read.")
                    continue
                project.files[inside] = path.read_text(encoding="utf-8-sig", errors="replace")
            except OSError:
                project.problems.append(f"{inside} could not be read.")
    return project
