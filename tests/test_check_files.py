import pytest
from helpers import HTML, JS, check, rule_ids, scan, serve

from wapt.checks.exposed_files import PEEK_BYTES, database_evidence, env_evidence, git_evidence

PAGE = (200, HTML, '<!doctype html><html><script src="/a.js"></script>')
MAP = '{"version": 3, "sources": ["a.ts"], "mappings": "AAAA"}'


def files(tmp_path, routes):
    with serve({"/": PAGE, **routes}) as site:
        result = scan(tmp_path, site.url)
    return {r for r in rule_ids(result) if r.startswith("FILES")}, check(result, "files"), site


def test_the_insecure_demo_is_caught_and_the_fixed_one_is_quiet(demo_results):
    found = [f for f in demo_results["insecure"]["findings"] if f["check"] == "files"]
    assert [(f["rule_id"], f["location"].split("/", 3)[3]) for f in found] == [
        ("FILES-001", ".env"), ("FILES-003", "backup.sql"), ("FILES-002", ".git/HEAD"), ("FILES-004", "assets/app.js.map"),
    ]  # fmt: skip
    # The fixed app answers all of these addresses with status 200 and its home page.
    assert check(demo_results["fixed"], "files")["status"] == "passed"


def test_env_values_are_never_kept(demo_results):
    text = str(demo_results["insecure"])
    assert "DATABASE_URL" in text and "not-a-real-password" not in text and "notes_admin" not in text


@pytest.mark.parametrize("status", [403, 404, 410, 401, 302])
def test_files_that_are_blocked_are_not_reported(tmp_path, status):
    found, result, _ = files(tmp_path, {"/.env": (status, [("Location", "/")], "A=1\nB=2")})
    assert found == set() and "/.env" not in str(result["problems"])


def test_server_errors_are_not_a_pass(tmp_path):
    found, result, _ = files(tmp_path, {"/a.js": (200, JS, ""), "/.env": (503, HTML, "busy")})
    assert found == set() and result["status"] == "partly_checked" and "/.env" not in result["looked_at"]
    assert result["problems"] == ["/.env: the site answered with an error (status 503)."]


@pytest.mark.parametrize(
    "text, expected",
    [
        ("A=1", True),
        ("# note\n\nexport KEY='x'\nOTHER = y\n", True),
        ("<!doctype html><html>\nA=1", False),
        ('{"A": "=1"}', False),
        ("Hello there\nThis is a page\nA=1", False),
        ("# only a comment", False),
        ("", False),
    ],
)
def test_env_content(text, expected):
    assert bool(env_evidence(text)) is expected


def test_long_env_files_are_summarised():
    assert "S14 and 5 more" in env_evidence("\n".join(f"S{n}=x" for n in range(20)))


def test_git_and_database_content():
    assert git_evidence("ref: refs/heads/main\n") and git_evidence("a" * 40)
    assert not git_evidence("<html>ref: refs/heads/main") and not git_evidence("Not found")
    assert database_evidence("SQLite format 3\x00...") and database_evidence("-- MySQL dump 10.13\n")
    assert database_evidence("SET x;\nINSERT INTO users VALUES (1);")
    assert not database_evidence("<p>\nCREATE TABLE is a SQL command") and not database_evidence("-- hello")


def test_only_the_start_of_a_file_is_read(tmp_path):
    body = b"SQLite format 3\x00" + b"\x00" * (PEEK_BYTES * 4)
    assert files(tmp_path, {"/db.sqlite3": (200, [], body)})[0] == {"FILES-003"}


@pytest.mark.parametrize(
    "script, headers, routes, found",
    [
        ("1\n//# sourceMappingURL=a.js.map", [], {"/a.js.map": (200, [], MAP)}, True),
        ("1", [], {"/a.js.map": (200, [], MAP)}, True),  # published, but not mentioned
        ("1", [("SourceMap", "/maps/a")], {"/maps/a": (200, [], MAP)}, True),
        ("1\n//# sourceMappingURL=data:application/json;base64,e30=", [], {}, True),
        ("1\n//# sourceMappingURL=a.js.map", [], {"/a.js.map": PAGE}, False),
        ("1\n//# sourceMappingURL=a.js.map", [], {"/a.js.map": (200, [], '{"version": 3}')}, False),
        ("1\n//# sourceMappingURL=https://maps.test/a.js.map", [], {}, False),
        ("1\n//# sourceMappingURL=a.js.map", [], {}, False),
    ],
)
def test_source_maps(tmp_path, script, headers, routes, found):
    ids, _, _ = files(tmp_path, {"/a.js": (200, [*JS, *headers], script), **routes})
    assert ids == ({"FILES-004"} if found else set())
