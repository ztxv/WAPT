"""Loads the rules files. All wording, severity and confidence comes from there, not from code."""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass
from pathlib import Path

from wapt.errors import ConfigError

RULES_DIR = Path(__file__).parent / "rules"
SEVERITIES = ("critical", "high", "medium", "low", "info")
CONFIDENCES = ("high", "medium", "low")
_TEXT_FIELDS = ("title", "check", "trigger", "what", "why", "fix")
_FIELDS = {"id", "severity", "confidence", "references", *_TEXT_FIELDS}


@dataclass(frozen=True)
class Reference:
    id: str
    title: str
    url: str


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    check: str
    severity: str
    confidence: str
    trigger: str
    what: str
    why: str
    fix: str
    references: tuple[Reference, ...]


@dataclass(frozen=True)
class RuleBook:
    version: str
    severity_guide: dict[str, str]
    confidence_guide: dict[str, str]
    rules: dict[str, Rule]

    def __getitem__(self, rule_id: str) -> Rule:
        return self.rules[rule_id]


def _read(path: Path) -> dict:
    try:
        return tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as error:
        raise ConfigError(f"The rules file {path.name} can't be read: {error}") from None


def _parse_rule(raw: dict, references: dict[str, Reference], source: str) -> Rule:
    name = f"{source}: rule {raw.get('id', '?')}"
    if set(raw) != _FIELDS:
        raise ConfigError(f"{name} has missing or unknown fields: {sorted(set(raw) ^ _FIELDS)}")
    if not re.fullmatch(r"[A-Z]+-\d{3}", raw["id"]):
        raise ConfigError(f"{name}: ids look like HEADERS-001.")
    if raw["severity"] not in SEVERITIES or raw["confidence"] not in CONFIDENCES:
        raise ConfigError(f"{name} has an unknown severity or confidence.")
    if any(not str(raw[key]).strip() for key in _TEXT_FIELDS):
        raise ConfigError(f"{name} has an empty text field.")
    missing = [key for key in raw["references"] if key not in references]
    if missing or not raw["references"]:
        raise ConfigError(f"{name} has no reference, or an unknown one: {missing}")
    return Rule(
        id=raw["id"],
        severity=raw["severity"],
        confidence=raw["confidence"],
        references=tuple(references[key] for key in raw["references"]),
        **{key: raw[key].strip() for key in _TEXT_FIELDS},
    )


def load_rules(folder: Path = RULES_DIR) -> RuleBook:
    guide = _read(folder / "guide.toml")
    references = {key: Reference(key, **value) for key, value in guide["references"].items()}
    rules: dict[str, Rule] = {}
    for path in sorted(folder.glob("*.toml")):
        if path.name == "guide.toml":
            continue
        for raw in _read(path).get("rule", []):
            rule = _parse_rule(raw, references, path.name)
            if rule.id in rules:
                raise ConfigError(f"{path.name}: {rule.id} is defined twice.")
            rules[rule.id] = rule
    return RuleBook(guide["version"], guide["severity"], guide["confidence"], rules)
