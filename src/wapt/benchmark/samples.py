"""Loads the sample apps and makes the copies that each have one flaw."""

from __future__ import annotations

import json
import re
import shutil
import tomllib
from dataclasses import dataclass
from pathlib import Path

from wapt.demo import fake_keys

APPS_DIR = Path(__file__).parent / "apps"
_NOT_PART_OF_THE_APP = shutil.ignore_patterns("expected.toml", "recordings", "node_modules", "__pycache__", "dist", ".next")


@dataclass(frozen=True)
class Flaw:
    id: str
    what: str
    rules: tuple[str, ...]  # every rule that should notice it; none if no rule covers it
    file: str | None  # where a source code rule should point
    live: bool  # does the running app behave differently?
    why_missed: str | None
    edits: tuple[dict[str, str], ...]


@dataclass(frozen=True)
class Sample:
    name: str
    title: str
    style: str
    hosting_redirects: bool
    flaws: tuple[Flaw, ...]

    @property
    def folder(self) -> Path:
        return APPS_DIR / self.name

    @property
    def recorded(self) -> bool:
        """Some apps are only here for their source code, so there's nothing to replay."""
        return (self.folder / "recordings").is_dir()

    def copy_to(self, folder: Path, flaw: Flaw | None = None) -> None:
        shutil.copytree(self.folder, folder, ignore=_NOT_PART_OF_THE_APP, dirs_exist_ok=True)
        for edit in flaw.edits if flaw else ():
            path = folder / edit["file"]
            if "create" in edit:
                path.parent.mkdir(parents=True, exist_ok=True)
                text = edit["create"]
            else:
                text = path.read_text("utf-8")
                if text.count(edit["find"]) != 1:
                    raise ValueError(f"{self.name}/{flaw.id}: the text to replace must be in {edit['file']} exactly once.")
                text = text.replace(edit["find"], edit["replace"])
            path.write_text(fill_keys(text), "utf-8", newline="\n")

    def recording(self, flaw: Flaw | None = None) -> dict:
        """What the running app sent. A flaw's file only holds the answers that differ from the clean app."""
        answers = _load(self.folder / "recordings" / "clean.json")
        if flaw and flaw.live:
            changes = _load(self.folder / "recordings" / f"{flaw.id}.json")
            for key in changes["gone"]:
                del answers[key]
            for key, answer in changes["answers"].items():
                answers[key] = {"body": answers[key]["body"], **answer} if answer.get("body_as_clean") else answer
        return answers


def fill_keys(text: str) -> str:
    """Put a made-up key where the text says {{NAME}}, so that no key-shaped text is stored in this repository."""
    return re.sub(r"\{\{([A-Z_]+)\}\}", lambda match: getattr(fake_keys, match.group(1)), text)


def _load(path: Path) -> dict:
    return json.loads(path.read_text("utf-8"))


def load_samples() -> tuple[Sample, ...]:
    samples = []
    for path in sorted(APPS_DIR.glob("*/expected.toml")):
        data = tomllib.loads(path.read_text("utf-8"))
        flaws = tuple(
            Flaw(
                raw["id"], raw["what"], tuple(raw["rules"]), raw.get("file"), raw.get("live", False), raw.get("why_missed"), tuple(raw["edit"])
            )
            for raw in data["flaw"]
        )
        samples.append(Sample(path.parent.name, data["title"], data["style"], data.get("hosting_redirects", False), flaws))
    return tuple(samples)
