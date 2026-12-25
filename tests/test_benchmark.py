"""The benchmark itself runs as its own step in the GitHub tests. These check that it can be trusted."""

import json
import re

import pytest

from wapt.benchmark import runner, tables
from wapt.benchmark.samples import APPS_DIR, load_samples
from wapt.patterns import find_keys
from wapt.rulebook import load_rules

SAMPLES = load_samples()
FLAWS = [(sample, flaw) for sample in SAMPLES for flaw in sample.flaws]


def numbers(caught=(), alarms=()):
    return {
        "flaws": [{"app": "a", "flaw": "f", "caught_by": list(caught)}],
        "false_alarms": [{"app": "a", "rule": rule, "place": "x.js", "title": "t"} for rule in alarms],
    }


@pytest.mark.parametrize("sample, flaw", FLAWS, ids=[f"{s.name}-{f.id}" for s, f in FLAWS])
def test_every_flaw_can_be_planted_and_changes_the_app(sample, flaw, tmp_path):
    sample.copy_to(tmp_path / "clean")
    sample.copy_to(tmp_path / "flawed", flaw)

    def files(folder):
        return {p.relative_to(folder).as_posix(): p.read_bytes() for p in folder.rglob("*") if p.is_file()}

    clean, flawed = files(tmp_path / "clean"), files(tmp_path / "flawed")
    changed = {name for name in flawed if clean.get(name) != flawed[name]}
    assert changed == {edit["file"] for edit in flaw.edits}
    assert flaw.file is None or flaw.file in changed
    assert "expected.toml" not in flawed
    if flaw.live:
        assert sample.recording(flaw) != sample.recording()


def test_expected_answers_make_sense():
    for sample, flaw in FLAWS:
        assert bool(flaw.rules) != bool(flaw.why_missed), f"{sample.name}/{flaw.id}"
        assert not any(rule.startswith("SOURCE") for rule in flaw.rules) or flaw.file, f"{sample.name}/{flaw.id}"
    assert sum(not flaw.rules for _, flaw in FLAWS) >= 5, "the benchmark must include flaws WAPT can't catch"


def test_apps_without_recordings_only_claim_what_can_be_seen_in_source_code():
    for sample in SAMPLES:
        if not sample.recorded:
            assert not any(flaw.live or not all(rule.startswith("SOURCE") for rule in flaw.rules) for flaw in sample.flaws), sample.name


def test_no_key_shaped_text_is_stored_in_the_repository():
    for path in APPS_DIR.rglob("*"):
        if path.is_file():
            assert not [m.kind.label for m in find_keys(path.read_text("utf-8"))], path


def test_a_lost_catch_or_a_new_false_alarm_counts_as_worse():
    before = numbers(["CORS-001"], ["SOURCE-001"])
    assert runner.worse_than_before(before, before) == []
    assert runner.worse_than_before(numbers(["CORS-001", "SOURCE-007"]), before) == []
    assert "CORS-001 used to catch this" in runner.worse_than_before(numbers([], ["SOURCE-001"]), before)[0]
    assert "new false alarm" in runner.worse_than_before(numbers(["CORS-001"], ["SOURCE-002"]), before)[0]


def test_a_source_rule_only_counts_if_it_points_at_the_right_file():
    flaw = next(f for _, f in FLAWS if f.rules == ("SOURCE-002",))
    assert runner._caught(flaw, {("SOURCE-002", flaw.file, "t")}) == ["SOURCE-002"]
    assert runner._caught(flaw, {("SOURCE-002", "some/other/file.js", "t")}) == []


def test_the_readme_shows_the_saved_numbers():
    saved = runner.saved_numbers()
    assert tables.README.read_text("utf-8") == tables.readme_with(saved)
    s = saved["summary"]
    assert s["caught"] + s["missed"] == s["flaws"] == len(FLAWS)
    assert re.search(rf"{s['caught']} of {s['flaws']} planted flaws caught", tables.as_text(saved))


def test_the_saved_numbers_cover_every_rule():
    assert set(load_rules().rules) <= set(json.loads(runner.NUMBERS_FILE.read_text("utf-8"))["rules"])
