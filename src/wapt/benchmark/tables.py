"""Shows the benchmark's numbers in the terminal and in README.md."""

from __future__ import annotations

import re
from pathlib import Path

from wapt.benchmark.runner import save_numbers
from wapt.report import count
from wapt.rulebook import load_rules

README = Path(__file__).parents[3] / "README.md"
_START, _END = "<!-- benchmark numbers: written by wapt benchmark --update -->", "<!-- end of benchmark numbers -->"


def _headline(numbers: dict) -> list[str]:
    s = numbers["summary"]
    return [
        f"{s['caught']} of {s['flaws']} planted flaws caught, {s['missed']} missed "
        f"({s['missed_with_no_rule']} of those are kinds of flaw WAPT has no rule for).",
        f"{count(s['false_alarms'], 'false alarm')} on the {s['apps']} clean apps.",
    ]


def _rows(numbers: dict) -> list[tuple[str, str, str, str, str]]:
    titles = {rule.id: rule.title for rule in load_rules().rules.values()}
    rows = []
    for rule, tally in numbers["rules"].items():
        planted = tally["caught"] + tally["missed"]
        caught, missed = (str(tally["caught"]), str(tally["missed"])) if planted else ("not measured", "not measured")
        rows.append((rule, titles.get(rule, ""), caught, missed, str(tally["false_alarms"])))
    no_rule = numbers["summary"]["missed_with_no_rule"]
    return [*rows, ("No rule", "Flaws WAPT has no rule for", "0", str(no_rule), "0")]


def _missed(numbers: dict) -> list[tuple[str, str, str]]:
    """Flaws that at least one rule should have caught and didn't, or that no rule covers."""
    rows = []
    for flaw in numbers["flaws"]:
        if not flaw["caught_by"]:
            rows.append((flaw["app"], flaw["what"], ", ".join(flaw["missed_by"]) or "no rule for this"))
    return rows


def as_text(numbers: dict) -> str:
    lines = [f"{'Rule':<13}{'Caught':>13}{'Missed':>14}{'False alarms':>14}  What it looks for"]
    lines += [f"{rule:<13}{caught:>13}{missed:>14}{alarms:>14}  {title}" for rule, title, caught, missed, alarms in _rows(numbers)]
    lines += ["", "Missed completely:"]
    lines += [f"  {app}: {what} ({rule})" for app, what, rule in _missed(numbers)]
    if numbers["false_alarms"]:
        lines += ["", "False alarms:"]
        lines += [f"  {a['app']}: {a['rule']} at {a['place']}: {a['title']}" for a in numbers["false_alarms"]]
    return "\n".join([*lines, "", *_headline(numbers)])


def as_markdown(numbers: dict) -> str:
    lines = [f"**{line}**" if number == 0 else line for number, line in enumerate(_headline(numbers))]
    lines += ["", "<details>", "<summary>Every rule, and every flaw it missed</summary>"]  # it's long, so GitHub folds it
    lines += ["", "| Rule | What it looks for | Caught | Missed | False alarms |", "| --- | --- | --- | --- | --- |"]
    lines += [f"| {' | '.join(row)} |" for row in _rows(numbers)]
    lines += ["", "Flaws it missed completely:", ""]
    lines += [f"- {what} ({app}, {rule})" for app, what, rule in _missed(numbers)]
    return "\n".join([*lines, "", "</details>"])


def readme_with(numbers: dict) -> str:
    text = README.read_text("utf-8")
    block = f"{_START}\n{as_markdown(numbers)}\n{_END}"
    return re.sub(re.escape(_START) + ".*?" + re.escape(_END), lambda _: block, text, flags=re.S)


def save(numbers: dict) -> None:
    save_numbers(numbers)
    README.write_text(readme_with(numbers), "utf-8", newline="\n")
