"""`wapt` has to work the same way in every terminal window, and say commands that work as written."""

import sys
from pathlib import Path

import pytest

from wapt import commands, home
from wapt.cli import main
from wapt.scope import load_scope

ROOT = Path(__file__).parent.parent


def test_the_shipped_scope_file_is_the_starting_one():
    assert (ROOT / "scope.toml").read_text("utf-8") == home.STARTING_SCOPE.read_text("utf-8")
    scope = load_scope(ROOT / "scope.toml")
    assert [site.host for site in scope.sites] == ["localhost"] and not scope.own_limits


def test_which_folder_is_used(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("WAPT_HOME", str(tmp_path / "chosen"))
    assert home.find_folder() == tmp_path / "chosen" and (tmp_path / "chosen" / "scope.toml").is_file()
    monkeypatch.delenv("WAPT_HOME")
    assert home.find_folder() == ROOT  # running from a copy of the repository
    monkeypatch.setattr(home, "CHECKOUT", tmp_path / "site-packages")
    monkeypatch.setattr(Path, "home", lambda: tmp_path / "me")
    assert home.find_folder() == tmp_path / "me" / "WAPT" and (tmp_path / "me" / "WAPT" / "scope.toml").is_file()
    (tmp_path / "scope.toml").write_text("", "utf-8")
    assert home.find_folder() == Path()


def test_an_existing_scope_file_is_never_overwritten(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    folder = tmp_path / "wapt-home"
    folder.mkdir()
    (folder / "scope.toml").write_text('[[sites]]\nhost = "mine.example"\n', "utf-8")
    assert main(["scope"]) == 0
    assert "mine.example" in (folder / "scope.toml").read_text("utf-8")


def test_wapt_alone_says_what_to_try(capsys):
    assert main([]) == 0
    assert "wapt demo --open" in capsys.readouterr().out


@pytest.mark.parametrize(
    "windows, python, expected",
    [
        (False, "/usr/bin/python3", "/usr/bin/python3 -m wapt serve"), (False, "/my python/bin/python", '"/my python/bin/python" -m wapt serve'),
        (True, r"C:\Python314\python.exe", r"C:\Python314\python.exe -m wapt serve"), (True, r"C:\Program Files\python.exe", r'& "C:\Program Files\python.exe" -m wapt serve'),
    ],
)  # fmt: skip
def test_commands_work_as_written(monkeypatch, windows, python, expected):
    assert commands.command("serve") == "wapt serve"
    monkeypatch.setattr("wapt.commands.shutil.which", lambda name: None)
    monkeypatch.setattr(sys, "executable", python)
    monkeypatch.setattr(commands, "WINDOWS", windows)
    assert commands.command("serve") == expected
    assert commands.install("fastapi").endswith("-m pip install fastapi")
