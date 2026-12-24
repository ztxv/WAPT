"""Runs WAPT on every sample app and counts what it caught, what it missed and its false alarms.

A flaw counts as caught by a rule only if that rule reports something on the flawed copy that it
didn't report on the clean app. A source code rule also has to point at the right file.
"""

from __future__ import annotations

import json
import re
import tempfile
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from wapt.benchmark.replay import replay_app
from wapt.benchmark.samples import Flaw, Sample, load_samples
from wapt.demo.server import run_app
from wapt.engine import Settings, run_scan
from wapt.rulebook import load_rules
from wapt.source import run_source_scan

NUMBERS_FILE = Path(__file__).parent / "numbers.json"
# The usual safety rules apply here too. These are the engine's own fixed maximums.
_SCOPE = '[[sites]]\nhost = "localhost"\n[limits]\nrequests_per_second = 10\nmax_requests = 300\n'
_WORKERS = 12

Found = set[tuple[str, str, str]]  # (rule id, file or address, title)


def _findings(result: dict) -> Found:
    # The line number and the port change from run to run, or when an edit moves code around.
    def place(location: str) -> str:
        return re.sub(r"^https?://localhost:\d+", "", re.sub(r":\d+$", "", location))

    return {(f["rule_id"], place(f["location"]), f["title"]) for f in result["findings"]}


def _look(sample: Sample, flaw: Flaw | None, folder: Path) -> Found:
    """Everything WAPT reports about one copy: its source code, and the running app if it was recorded."""
    name = flaw.id if flaw else "clean"
    settings = Settings(folder / "scope.toml", folder / "scans" / sample.name / name, folder / "tokens.json")
    code = folder / "code" / name / sample.name
    sample.copy_to(code, flaw)
    found = _findings(run_source_scan(code, settings).result)
    if sample.recorded and (flaw is None or flaw.live):
        recording = sample.recording(flaw)
        with run_app(lambda origin: replay_app(recording, origin, sample.hosting_redirects)) as site:
            scan = run_scan(site.https_url, settings, http_port=site.http_port, local_ca_file=site.ca_file)
        found |= _findings(scan.result)
    return found


def _caught(flaw: Flaw, new: Found) -> list[str]:
    def by(rule: str) -> bool:
        return any(r == rule and (place == flaw.file or not rule.startswith("SOURCE")) for r, place, _ in new)

    return [rule for rule in flaw.rules if by(rule)]


def run_benchmark(progress: Callable[[str], None] = lambda text: None) -> dict:
    """Return the numbers. The same version of WAPT always gives the same ones."""
    samples = load_samples()
    jobs = [(sample, flaw) for sample in samples for flaw in (None, *sample.flaws)]
    with tempfile.TemporaryDirectory(prefix="wapt-benchmark-") as temporary:
        folder = Path(temporary)
        (folder / "scope.toml").write_text(_SCOPE, "utf-8")
        with ThreadPoolExecutor(_WORKERS) as pool:
            waiting = {(s.name, f.id if f else None): pool.submit(_look, s, f, folder) for s, f in jobs}
            found = {}
            for number, (key, job) in enumerate(waiting.items(), start=1):
                found[key] = job.result()
                progress(f"[{number}/{len(jobs)}] {key[0]}: {key[1] or 'the clean app'}")

    names = sorted({*load_rules().rules, *(rule for _, flaw in jobs if flaw for rule in flaw.rules)})
    rules = {rule: {"caught": 0, "missed": 0, "false_alarms": 0} for rule in names}
    flaws, alarms = [], []
    for sample in samples:
        clean = found[(sample.name, None)]
        for rule, place, title in sorted(clean):
            rules[rule]["false_alarms"] += 1
            alarms.append({"app": sample.name, "rule": rule, "place": place, "title": title})
        for flaw in sample.flaws:
            caught = _caught(flaw, found[(sample.name, flaw.id)] - clean)
            missed = [rule for rule in flaw.rules if rule not in caught]
            for rule in flaw.rules:
                rules[rule]["caught" if rule in caught else "missed"] += 1
            flaws.append({"app": sample.name, "flaw": flaw.id, "what": flaw.what, "caught_by": caught, "missed_by": missed})
    return {
        "summary": {
            "apps": len(samples),
            "flaws": len(flaws),
            "caught": sum(bool(f["caught_by"]) for f in flaws),
            "missed": sum(not f["caught_by"] for f in flaws),
            "missed_with_no_rule": sum(not f["caught_by"] and not f["missed_by"] for f in flaws),
            "false_alarms": len(alarms),
        },
        "rules": rules,
        "flaws": flaws,
        "false_alarms": alarms,
    }


def worse_than_before(now: dict, before: dict) -> list[str]:
    """Say what got worse: a flaw a rule used to catch, or a new false alarm."""
    problems = []
    old_flaws = {(f["app"], f["flaw"]): f for f in before["flaws"]}
    new_flaws = {(f["app"], f["flaw"]): f for f in now["flaws"]}
    for key, old in old_flaws.items():
        caught = new_flaws.get(key, {"caught_by": []})["caught_by"]
        problems += [f"{key[0]}/{key[1]}: {rule} used to catch this and now doesn't." for rule in old["caught_by"] if rule not in caught]
    known = [tuple(sorted(alarm.items())) for alarm in before["false_alarms"]]
    problems += [
        f"{alarm['app']}: new false alarm from {alarm['rule']} at {alarm['place']}."
        for alarm in now["false_alarms"]
        if tuple(sorted(alarm.items())) not in known
    ]
    return problems


def saved_numbers() -> dict:
    return json.loads(NUMBERS_FILE.read_text("utf-8"))


def save_numbers(numbers: dict) -> None:
    NUMBERS_FILE.write_text(json.dumps(numbers, indent=2, ensure_ascii=False) + "\n", "utf-8", newline="\n")
