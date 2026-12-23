import shutil

import pytest

from wapt.errors import ConfigError
from wapt.rulebook import CONFIDENCES, RULES_DIR, SEVERITIES, load_rules

RULE = """[[rule]]
id = "TEST-001"
title = "t"
check = "test"
severity = "low"
confidence = "high"
trigger = "t"
what = "t"
why = "t"
fix = "t"
references = ["CWE-79"]
"""


def test_the_shipped_rules_load_and_every_level_is_explained():
    rules = load_rules()
    assert set(rules.severity_guide) == set(SEVERITIES) and set(rules.confidence_guide) == set(CONFIDENCES)
    for rule in rules.rules.values():
        assert all(reference.url.startswith("https://") for reference in rule.references)


@pytest.mark.parametrize(
    "old, new, message",
    [
        ("", "", None),
        ('"low"', '"terrible"', "unknown severity"),
        ("TEST-001", "test1", "ids look like"),
        ("CWE-79", "CWE-0", "unknown one"),
        ('why = "t"\n', "", "missing or unknown fields"),
        ('why = "t"', 'why = " "', "empty text"),
        ("[[rule]]", RULE + "[[rule]]", "defined twice"),
    ],
)
def test_broken_rules_are_rejected(tmp_path, old, new, message):
    shutil.copy(RULES_DIR / "guide.toml", tmp_path)
    (tmp_path / "test.toml").write_text(RULE.replace(old, new) if old else RULE, "utf-8")
    if message is None:
        assert load_rules(tmp_path)["TEST-001"].title == "t"
    else:
        with pytest.raises(ConfigError, match=message):
            load_rules(tmp_path)
