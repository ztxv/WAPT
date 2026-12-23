"""The shapes of a finding, a check's outcome and a whole scan result.

docs/results-format.md describes the JSON these turn into. Change them together.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field

from wapt.masking import clean
from wapt.rulebook import CONFIDENCES, SEVERITIES, Rule

FORMAT_NAME = "wapt-result"
FORMAT_VERSION = "1.0"

PASSED = "passed"
FOUND = "findings"
COULD_NOT_CHECK = "could_not_check"
NOT_APPLICABLE = "not_applicable"


@dataclass(frozen=True)
class Finding:
    rule: Rule
    location: str
    evidence: tuple[tuple[str, str], ...]
    subject: str = ""  # which key or cookie it is, when one rule can apply to several

    @property
    def title(self) -> str:
        return f"{self.rule.title}: {self.subject}" if self.subject else self.rule.title

    @property
    def id(self) -> str:
        """The same problem in the same place gets the same id in every scan."""
        digest = hashlib.sha256(repr((self.rule.id, self.location, self.evidence)).encode()).hexdigest()
        return f"{self.rule.id}-{digest[:8]}"

    @property
    def sort_key(self) -> tuple:
        return (
            SEVERITIES.index(self.rule.severity),
            CONFIDENCES.index(self.rule.confidence),
            self.rule.id,
            self.location,
            self.id,
        )

    def to_dict(self) -> dict:
        rule = self.rule
        return {
            "id": self.id,
            "rule_id": rule.id,
            "check": rule.check,
            "title": self.title,
            "severity": rule.severity,
            "confidence": rule.confidence,
            "location": self.location,
            "evidence": [{"label": label, "value": value} for label, value in self.evidence],
            "what": rule.what,
            "why": rule.why,
            "fix": rule.fix,
            "references": [{"id": r.id, "title": r.title, "url": r.url} for r in rule.references],
        }


@dataclass
class Outcome:
    """What one check has to say. A check that hit a problem is never counted as passed."""

    findings: list[Finding] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    skipped: str | None = None  # why this check doesn't apply to this target
    _seen: set[Finding] = field(default_factory=set, repr=False)

    def add(self, rule: Rule, location: str, *evidence: tuple[str, str], subject: str = "") -> None:
        cleaned = tuple((label, clean(value)) for label, value in evidence)
        finding = Finding(rule, clean(location), cleaned, clean(subject, limit=80))
        if finding not in self._seen:
            self._seen.add(finding)
            self.findings.append(finding)

    def problem(self, text: object) -> None:
        message = clean(str(text))
        if message not in self.problems:
            self.problems.append(message)

    def note(self, text: str) -> None:
        message = clean(text)
        if message not in self.notes:
            self.notes.append(message)

    @property
    def status(self) -> str:
        if self.findings:
            return FOUND
        if self.problems:
            return COULD_NOT_CHECK
        return NOT_APPLICABLE if self.skipped else PASSED

    def to_dict(self, check_id: str, title: str) -> dict:
        return {
            "id": check_id,
            "title": title,
            "status": self.status,
            "problems": self.problems,
            "notes": self.notes + ([self.skipped] if self.skipped else []),
        }


def build_result(
    *,
    scan: dict,
    outcomes: list[tuple[str, str, Outcome]],
    rules_version: str,
    tool_version: str,
    coverage: dict,
) -> dict:
    """Assemble the JSON result. Only scan.id, scan.started_at and scan.finished_at may vary."""
    findings = sorted((f for _, _, o in outcomes for f in o.findings), key=lambda f: f.sort_key)
    top: dict[str, str] = {}  # rule id -> its first finding, so the top three are three different fixes
    for finding in findings:
        if finding.rule.severity != "info":
            top.setdefault(finding.rule.id, finding.id)
    return {
        "format": FORMAT_NAME,
        "format_version": FORMAT_VERSION,
        "tool": {"name": "WAPT", "version": tool_version, "rules_version": rules_version},
        "scan": scan,
        "summary": {
            "total": len(findings),
            "by_severity": {s: sum(f.rule.severity == s for f in findings) for s in SEVERITIES},
            "top_fixes": list(top.values())[:3],
        },
        "checks": [outcome.to_dict(check_id, title) for check_id, title, outcome in outcomes],
        "findings": [finding.to_dict() for finding in findings],
        "coverage": coverage,
    }
