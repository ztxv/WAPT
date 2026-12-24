import json
import time
from pathlib import Path

import jsonschema
import pytest

from wapt.cli import main
from wapt.engine import Settings
from wapt.errors import ConfigError
from wapt.source import run_source_scan
from wapt.source.dependencies import first_safe_version, is_affected, parse_version

SCHEMA = json.loads((Path(__file__).parent.parent / "docs" / "results.schema.json").read_text("utf-8"))


def lock(**packages):
    entries = {f"node_modules/{name.replace('__', '/')}": {"version": version} for name, version in packages.items()}
    return json.dumps({"lockfileVersion": 3, "packages": {"": {}, **entries}})


INSECURE = {
    "package.json": '{"dependencies": {"next": "15.0.0", "@supabase/supabase-js": "2"}}',
    "package-lock.json": lock(next="15.0.0", react="19.0.0"),
    "requirements.txt": "Django==3.2.0\n",
    "app/api/notes/route.ts": "// TODO: check auth\nexport async function POST(req: Request) {\n"
    "  const body = await req.json();\n  return Response.json(await db.insert(body));\n}\n",
    "server.js": 'app.get("/api/orders", async (req, res) => {\n  res.json(await db.find(req.query.id));\n});\n',
    "main.py": '@app.route("/api/pay", methods=["POST"])\ndef pay():\n    db.session.add(request.json)\n    return "ok"\n',
    "supabase/migrations/001.sql": "create table public.notes (id int);\n-- alter table notes enable row level security;\n",
}
def check(result, check_id):
    return next(c for c in result["checks"] if c["id"] == check_id)


FIXED = {
    "package.json": '{"dependencies": {"next": "99.0.0", "@supabase/supabase-js": "2"}}',
    "package-lock.json": lock(next="99.0.0", react="19.0.0"),
    "requirements.txt": "Django==99.0\n",
    "app/api/notes/route.ts": "export async function POST(req: Request) {\n  const user = await getUser(req);\n"
    "  if (!user) return new Response(null, { status: 401 });\n  const body = Note.safeParse(await req.json());\n}\n",
    "server.js": 'app.get("/api/orders", requireAuth, async (req, res) => {\n  res.json(await db.find(Number(req.query.id)));\n});\n'
    'app.get("/api/health", (req, res) => res.send("ok"));\n',
    "main.py": '@app.route("/api/pay", methods=["POST"])\n@login_required\ndef pay():\n    data = schema.validate(request.json)\n    return "ok"\n',
    "supabase/migrations/001.sql": "create table public.notes (id int);\n",
    "supabase/migrations/002.sql": 'ALTER TABLE ONLY "public"."notes" ENABLE ROW LEVEL SECURITY;\ncreate table private.jobs (id int);\n',
}


def look(tmp_path, files):
    folder = tmp_path / "my-app"
    for name, text in files.items():
        path = folder / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, "utf-8")
    return run_source_scan(folder, Settings(scans_dir=tmp_path / "scans")).result


def places(result):
    return sorted((f["rule_id"], f["location"]) for f in result["findings"])


def test_the_insecure_project_is_caught(tmp_path):
    result = look(tmp_path, INSECURE)
    assert places(result) == [
        ("SOURCE-001", "app/api/notes/route.ts:2"), ("SOURCE-001", "main.py:1"), ("SOURCE-001", "server.js:1"),
        ("SOURCE-002", "app/api/notes/route.ts:2"), ("SOURCE-002", "main.py:1"), ("SOURCE-002", "server.js:1"),
        ("SOURCE-003", "supabase/migrations/001.sql:1"),
        ("SOURCE-004", "package-lock.json"), ("SOURCE-004", "requirements.txt"),
    ]  # fmt: skip
    assert {f["confidence"] for f in result["findings"]} == {"low"}  # all shown as "needs a look"
    jsonschema.validate(result, SCHEMA)


def test_the_fixed_project_is_quiet(tmp_path):
    result = look(tmp_path, FIXED)
    statuses = {c["id"]: c["status"] for c in result["checks"]}
    assert result["findings"] == [] and statuses == {
        "source-auth": "passed",
        "source-input": "passed",
        "source-login-limit": "nothing_to_check",
        "source-login-cookie": "nothing_to_check",
        "source-login-timing": "nothing_to_check",
        "source-cors": "nothing_to_check",
        "source-database": "passed",
        "source-dependencies": "partly_checked",
    }
    assert "GET /api/health" in result["checks"][0]["notes"][0]


def test_two_looks_at_the_same_project_match(tmp_path):
    first, second = look(tmp_path, INSECURE), look(tmp_path, INSECURE)
    for result in (first, second):
        for key in ("id", "started_at", "finished_at"):
            del result["scan"][key]
    assert first == second


def test_an_ordinary_folder_is_not_a_pass(tmp_path):
    result = look(tmp_path, {"readme.md": "hi", "index.js": "console.log(1)"})
    assert check(result, "source-database")["status"] == "not_applicable"
    assert {c["status"] for c in result["checks"] if c["id"] != "source-database"} == {"nothing_to_check"}


def test_middleware_that_mentions_logins_is_not_reported_as_a_pass(tmp_path):
    result = look(tmp_path, {**INSECURE, "middleware.ts": "export default clerkMiddleware(async (auth) => { await auth.protect() })"})
    assert result["checks"][0]["status"] == "partly_checked" and "middleware.ts mentions logins" in result["checks"][0]["gaps"][0]


def test_installed_packages_and_built_files_are_left_out(tmp_path):
    route = 'app.post("/x", (req, res) => save(req.body));'
    names = ("node_modules/a/i.js", "dist/i.js", ".next/i.js", "venv/i.js", "src/i.test.js", "tests/i.js")
    assert look(tmp_path, dict.fromkeys(names, route))["findings"] == []


@pytest.mark.parametrize(
    "code",
    [
        'router.use(requireAuth);\nrouter.post("/x", (req, res) => 1);',
        'app.post("/login", (req, res) => 1);',
        'app.post("/x", (req, res) => { if (!req.session.user) return; });',
    ],
)
def test_routes_with_a_login_check_or_a_public_name_are_quiet(tmp_path, code):
    assert look(tmp_path, {"server.js": code})["findings"] == []


@pytest.mark.parametrize("code", ['const author = 1; app.post("/x", (req, res) => author);', 'app.post("/x", (q, s) => localStorage);'])
def test_words_that_only_resemble_login_checks_do_not_count(tmp_path, code):
    assert [f["rule_id"] for f in look(tmp_path, {"server.js": code})["findings"]] == ["SOURCE-001"]


@pytest.mark.parametrize(
    "sql, found",
    [
        ("create table a (id int);", True),
        ("create table if not exists a (id int); alter table a enable row level security;", False),
        ("create table a (id int); alter table a enable row level security; alter table a disable row level security;", True),
        ("create table a (id int); drop table a;", False),
        ("create table auth.a (id int);", False),
        ("/* create table a (id int); */", False),
    ],
)
def test_row_level_security(tmp_path, sql, found):
    result = look(tmp_path, {"supabase/schema.sql": sql})
    assert [f["rule_id"] for f in result["findings"]] == (["SOURCE-003"] if found else [])


def test_databases_that_browsers_cannot_reach_are_left_alone(tmp_path):
    result = look(tmp_path, {"db/schema.sql": "create table a (id int);"})
    assert result["findings"] == [] and check(result, "source-database")["status"] == "not_applicable"


def test_a_supabase_project_without_sql_files_could_not_be_checked(tmp_path):
    result = look(tmp_path, {"package.json": '{"dependencies": {"@supabase/ssr": "1"}}'})
    assert check(result, "source-database")["status"] == "could_not_check"


def test_versions_sort_correctly():
    order = ["1.9", "1.10.0-canary.2", "1.10.0-canary.10", "1.10", "1.10.1rc1", "1.10.1", "2.0.0a1", "2"]
    parsed = [parse_version(text) for text in order]
    assert parsed == sorted(parsed) and parse_version("1.10") == parse_version("1.10.0")
    assert parse_version("workspace:*") is None and parse_version("latest") is None


def test_affected_ranges_and_the_first_safe_version():
    ranges = [["1.0.0", "1.2.3"], ["2.0.0", "2.1.0"]]
    affected = {v: is_affected(parse_version(v), ranges) for v in ("0.9", "1.0.0", "1.2.2", "1.2.3", "2.0.5", "2.1.0", "3.0")}
    assert [v for v, bad in affected.items() if bad] == ["1.0.0", "1.2.2", "2.0.5"]
    advisories = [{"ranges": ranges}, {"ranges": [["1.2.0", "1.2.9"]]}]
    assert first_safe_version(parse_version("1.0.0"), advisories) == "1.2.9"
    assert first_safe_version(parse_version("1.0.0"), [{"ranges": [["0", None]]}]) is None


def test_a_broken_lock_file_is_couldnt_check(tmp_path):
    result = look(tmp_path, {"package-lock.json": "{"})
    assert check(result, "source-dependencies")["status"] == "could_not_check"


def test_unreadable_lock_files_are_mentioned_and_package_json_is_used(tmp_path):
    result = look(tmp_path, {"package.json": '{"dependencies": {"next": "^15.0.0"}}', "pnpm-lock.yaml": "x"})
    [finding] = result["findings"]
    assert "lowest version package.json allows" in finding["evidence"][0]["value"]
    assert "pnpm-lock.yaml" in check(result, "source-dependencies")["gaps"][0]


def test_packages_without_an_exact_version_are_not_a_pass(tmp_path):
    files = {"requirements.txt": "# notes\n-r more.txt\nDjango>=4\nmy_own_thing\nflask[async] == 99.0 ; python_version > '3'\n"}
    files["web/package.json"] = '{"dependencies": {"next": "latest"}}'
    packages = check(look(tmp_path, files), "source-dependencies")
    assert packages["status"] == "partly_checked" and len(packages["problems"]) == 2
    assert "exact version of Django" in packages["problems"][0] and "exact version of next" in packages["problems"][1]


def test_keys_in_source_code_are_masked(tmp_path):
    from test_masking import KEYS

    key = KEYS["OpenAI API key"]
    result = look(tmp_path, {"server.js": f'app.post("/x/{key}", (req, res) => 1);'})
    assert result["findings"] and key not in json.dumps(result)


def test_the_command_and_a_missing_folder(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    look(tmp_path, INSECURE)
    assert main(["source", "my-app"]) == 0 and "(needs a look)" in capsys.readouterr().out
    assert main(["source", "nowhere"]) == 2 and "There is no folder" in capsys.readouterr().err
    with pytest.raises(ConfigError):
        run_source_scan(tmp_path / "nowhere")


@pytest.mark.parametrize("name", ["a.js", "a.py", "a.sql", "supabase/b.sql", "requirements.txt", "package.json"])
def test_strange_files_do_not_hang_the_scan(tmp_path, name):
    pieces = ["app", "app.post('/x',", "/*", "@app.get('/x')\n", ".use(", "create table ", "alter table a ", '"', " ", "\n"]
    files = {f"{number}/{name}": piece * (150_000 // len(piece)) for number, piece in enumerate(pieces)}
    start = time.process_time()
    look(tmp_path, files)
    assert time.process_time() - start < 10
