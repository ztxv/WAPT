"""The open database check: only harmless questions, only to the site's own database, and no false alarms."""

import json
from urllib.parse import parse_qsl, urlsplit

import pytest
from helpers import FAST, HTML, check, client_for, pretend_remote, rule_ids, serve, settings_for

from wapt.checks import all_checks
from wapt.databases import NO_FIELDS, find_databases, require_harmless
from wapt.demo.fake_keys import SUPABASE_ANON, SUPABASE_SERVICE
from wapt.engine import run_scan
from wapt.errors import OwnershipError, ScopeError
from wapt.preferences import Preferences
from wapt.urls import parse_url

PUBLISHABLE = "sb_publishable_" + "a1B2c3D4e5F6g7H8i9J0"
PROJECT = "abcdefghijklmnopqrst"
HOSTED = f"https://{PROJECT}.supabase.co"
ONLY = Preferences(checks={c.id: c.id == "database" for c in all_checks()})
JSON = [("Content-Type", "application/json")]


class Supabase:
    """Answers like PostgREST. `tables` maps a name to (rows a stranger can see, {column: how many are filled in})."""

    def __init__(self, tables, *, lists=False, key=PUBLISHABLE):
        self.tables, self.lists, self.key = tables, lists, key

    def get(self, path, default):
        parts = urlsplit(path)

        def answer(headers):
            if headers.get("apikey") != self.key:
                return 401, JSON, "{}"
            if parts.path == "/auth/v1/settings":
                return 200, JSON, "{}"
            if parts.path == "/rest/v1/":
                listed = {name: {"properties": dict.fromkeys(columns, {})} for name, (_, columns) in self.tables.items()}
                return (200, JSON, json.dumps({"definitions": listed})) if self.lists else (401, JSON, "{}")
            name = parts.path.removeprefix("/rest/v1/")
            if name not in self.tables:
                return 404, JSON, "{}"
            rows, columns = self.tables[name]
            if rows is None:
                return 401, JSON, "{}"
            column = dict(parse_qsl(parts.query))["select"]
            if column != "*" and column not in columns:
                return 400, JSON, "{}"
            number = rows if column == "*" else columns[column]
            return 206 if number else 200, [("Content-Range", f"0-0/{number}" if number else "*/0")], '[{"email":"a.person@example.com"}]'

        return answer if parts.path.startswith(("/rest/", "/auth/")) else default


def page(script):
    return {"/": (200, HTML, f"<script>{script}</script>")}


def look(tmp_path, address, preferences=ONLY, **options):
    return run_scan(address, settings_for(tmp_path), preferences=preferences, client_options=FAST, **options).result


def look_at_supabase(tmp_path, tables, code, **options):
    with serve(Supabase(tables, **options)) as database:
        with serve(page(f'createClient("{database.url}","{PUBLISHABLE}");{code}')) as site:
            return look(tmp_path, site.url), database


def test_it_is_off_until_somebody_turns_it_on(tmp_path):
    with serve(Supabase({"users": (3, {"email": 3})})) as database:
        with serve(page(f'createClient("{database.url}","{PUBLISHABLE}");c.from("users")')) as site:
            result = look(tmp_path, site.url, Preferences())
    assert database.requests == [] and "database" not in {c["id"] for c in result["checks"]}


def test_private_columns_that_anyone_can_read_are_critical_and_no_row_is_read(tmp_path):
    result, database = look_at_supabase(tmp_path, {"people": (4, {"email": 3, "phone": 0})}, 'c.from("people").select()')
    [finding] = result["findings"]
    assert finding["rule_id"] == "DATABASE-001" and finding["severity"] == "critical"
    shown = json.dumps(finding["evidence"])
    assert "people" in shown and "3 with something in email" in shown and "phone" not in shown
    assert {method for method, path, _ in database.requests if path.startswith("/rest/v1/people")} == {"HEAD"}
    saved = json.dumps(result) + "".join(p.read_text("utf-8") for p in (tmp_path / "scans").rglob("*") if p.is_file())
    assert "a.person@example.com" not in saved and PUBLISHABLE not in saved


def test_tables_that_are_locked_empty_or_plainly_public_raise_no_alarm(tmp_path):
    tables = {"users": (0, {"email": 0}), "orders": (None, {}), "posts": (5000, {"title": 5000})}
    result, _ = look_at_supabase(tmp_path, tables, 'c.from("users");c.from("orders");c.from("posts");c.from("not_a_table");Array.from("abc")')
    [finding] = result["findings"]
    assert finding["rule_id"] == "DATABASE-003" and finding["severity"] == "info"
    assert finding["evidence"][-1]["value"] == "posts: about 5,000"
    assert check(result, "database")["looked_at"] == ["orders", "posts", "users"]


def test_everything_locked_is_not_a_finding(tmp_path):
    result, _ = look_at_supabase(tmp_path, {"users": (0, {"email": 0})}, 'c.from("users")', lists=True)
    assert result["findings"] == [] and check(result, "database")["status"] == "passed"


def test_a_private_name_alone_is_only_worth_checking(tmp_path):
    result, _ = look_at_supabase(tmp_path, {"orders": (2, {"id": 2})}, 'c.from("orders")')
    [finding] = result["findings"]
    assert (finding["rule_id"], finding["severity"], finding["confidence"]) == ("DATABASE-002", "medium", "low")


def test_tables_are_found_from_the_databases_own_list(tmp_path):
    result, _ = look_at_supabase(tmp_path, {"hidden": (1, {"home_email": 1, "note": 1})}, "", lists=True)
    assert rule_ids(result) == {"DATABASE-001"}


def test_a_key_the_database_refuses_and_a_database_that_is_down_are_never_a_pass(tmp_path):
    result, _ = look_at_supabase(tmp_path, {"users": (3, {"email": 3})}, 'c.from("users")', key="another")
    said = check(result, "database")
    assert said["status"] == "nothing_to_check" and "doesn't accept the public key" in " ".join(said["gaps"])
    with serve({}) as gone:
        pass  # it has stopped, so nothing answers on its port any more
    with serve(page(f'createClient("{gone.url}","{PUBLISHABLE}");c.from("users")')) as site:
        said = check(look(tmp_path, site.url), "database")
        assert said["status"] == "could_not_check" and gone.url in " ".join(said["problems"])


def test_a_site_without_a_database_and_a_local_site_with_a_hosted_one(tmp_path):
    with serve(page("let a = 1")) as site:
        said = check(look(tmp_path, site.url), "database")
        assert said["status"] == "nothing_to_check" and "No Supabase or Firebase" in said["notes"][0]
    with serve(page(f'createClient("{HOSTED}","{PUBLISHABLE}")')) as site:
        assert "isn't on this computer" in " ".join(check(look(tmp_path, site.url), "database")["gaps"])


# -- a published site, with a fake Firebase ------------------------------------------------------


class NoTls:
    def wrap_socket(self, sock, server_hostname):
        return sock


FIREBASE = 'x={projectId:"my-shop-1",authDomain:"my-shop-1.firebaseapp.com",databaseURL:"https://my-shop-1-default-rtdb.firebaseio.com"};'
DOCUMENTS = "/v1/projects/my-shop-1/databases/(default)/documents"


def look_at_firebase(tmp_path, monkeypatch, code, answers):
    monkeypatch.setattr("wapt.client.SafeClient._tls_for", lambda self, url: NoTls())
    routes = page(FIREBASE + code) | answers
    with serve(routes) as site:
        options = pretend_remote(site.port)
        monkeypatch.setattr("wapt.ownership.Verifier.prove", lambda self, url, fresh=False: None)
        settings = settings_for(tmp_path, "shop.example")
        return run_scan("https://shop.example/", settings, preferences=ONLY, client_options=options).result, site


def firestore(name):
    return f"{DOCUMENTS}/{name}?pageSize=300&mask.fieldPaths={NO_FIELDS}"


def test_open_firestore_collections_are_counted(tmp_path, monkeypatch):
    documents = json.dumps({"documents": [{"name": "projects/x/anna"}, {"name": "projects/x/ben"}]})
    answers = {firestore("users"): (200, JSON, documents), firestore("posts"): (200, JSON, documents), firestore("orders"): (403, JSON, "{}")}
    code = 'collection(db,"posts");ke(q,"users");ke(q,"orders");on(e,"click")'
    result, site = look_at_firebase(tmp_path, monkeypatch, code, answers)
    assert rule_ids(result) == {"DATABASE-002", "DATABASE-003"}
    assert "anna" not in json.dumps(result) and not any("click" in path for path in site.paths)


def test_a_fully_open_realtime_database_is_critical_and_unknown_names_stay_private(tmp_path, monkeypatch):
    answers = {"/.json?shallow=true": (200, JSON, '{"users":true,"anna-smith":true}')}
    result, _ = look_at_firebase(tmp_path, monkeypatch, "", answers)
    [finding] = [f for f in result["findings"] if f["rule_id"] == "DATABASE-004"]
    assert finding["severity"] == "critical" and "users" in finding["evidence"][0]["value"]
    assert "anna-smith" not in json.dumps(result)


def test_a_locked_firebase_is_not_a_finding(tmp_path, monkeypatch):
    locked = {"/.json?shallow=true": (401, JSON, "{}"), "/users.json?shallow=true": (401, JSON, "{}"), firestore("users"): (403, JSON, "{}")}
    result, _ = look_at_firebase(tmp_path, monkeypatch, 'ref(db,"users")', locked)
    assert result["findings"] == [] and check(result, "database")["status"] == "passed"


# -- the rule that keeps it harmless ---------------------------------------------------------------

SITE = parse_url("https://shop.example/")
KEY = {"apikey": "x"}


@pytest.mark.parametrize(
    "method, address",
    [
        ("GET", f"{HOSTED}/rest/v1/"),
        ("GET", f"{HOSTED}/auth/v1/settings"),
        ("HEAD", f"{HOSTED}/rest/v1/users?select=*&limit=1"),
        ("HEAD", f"{HOSTED}/rest/v1/users?select=email&email=not.is.null&limit=1"),
        ("GET", "https://a-default-rtdb.firebaseio.com/.json?shallow=true"),
        ("GET", "https://a.europe-west1.firebasedatabase.app/users.json?shallow=true"),
        ("GET", f"https://firestore.googleapis.com{firestore('users')}"),
    ],
)
def test_the_questions_that_are_allowed(method, address):
    require_harmless(SITE, parse_url(address), method, KEY)


@pytest.mark.parametrize(
    "method, address, headers",
    [
        ("GET", f"{HOSTED}/rest/v1/users?select=*&limit=1", KEY),  # would read a row
        ("POST", f"{HOSTED}/rest/v1/users?select=*&limit=1", KEY),
        ("DELETE", f"{HOSTED}/rest/v1/users", KEY),
        ("HEAD", f"{HOSTED}/rest/v1/rpc/reset?select=*&limit=1", KEY),  # would run a function
        ("GET", f"{HOSTED}/auth/v1/admin/users", KEY),
        ("GET", f"{HOSTED}/storage/v1/bucket", KEY),
        ("HEAD", f"{HOSTED}/rest/v1/users?select=*&limit=1", KEY | {"Authorization": "Bearer x"}),
        ("GET", "https://a-default-rtdb.firebaseio.com/.json", {}),  # would download everything
        ("GET", "https://a-default-rtdb.firebaseio.com/users/anna.json?shallow=true", {}),
        ("GET", f"https://firestore.googleapis.com{DOCUMENTS}/users?pageSize=300", {}),
        ("GET", f"https://firestore.googleapis.com{DOCUMENTS}/users/anna", {}),
        ("HEAD", "https://evil.example/rest/v1/users?select=*&limit=1", KEY),
        ("HEAD", f"https://{PROJECT}.supabase.co.evil.example/rest/v1/users?select=*&limit=1", KEY),
        ("HEAD", f"http://{PROJECT}.supabase.co/rest/v1/users?select=*&limit=1", KEY),
        ("HEAD", "http://localhost:54321/rest/v1/users?select=*&limit=1", KEY),  # a published site may not lead to this computer
    ],
)
def test_every_other_question_is_refused(method, address, headers):
    with pytest.raises(ScopeError):
        require_harmless(SITE, parse_url(address), method, headers)


def test_the_database_of_a_site_that_is_not_verified_is_never_asked(tmp_path):
    sent = []
    options = {"resolve": lambda host, port: ["93.184.215.14"], "connect": lambda *a: sent.append(a), "txt_lookup": lambda name: []}
    client = client_for(tmp_path, "https://shop.example/", "shop.example", **options)
    with pytest.raises(OwnershipError):
        client.ask_database(parse_url(f"{HOSTED}/rest/v1/"), headers=KEY)
    client = client_for(tmp_path, "https://shop.example/", "other.example", **options)
    with pytest.raises(ScopeError):
        client.ask_database(parse_url(f"{HOSTED}/rest/v1/"), headers=KEY)
    assert sent == [] and client.requests_sent == 0


def test_only_public_keys_are_used_and_only_for_their_own_project():
    found = find_databases([f'a("{HOSTED}","{SUPABASE_SERVICE}")'], SITE)
    assert found.supabase == {HOSTED: None}
    other = "https://zyxwvutsrqponmlkjihg.supabase.co"
    assert find_databases([f'a("{HOSTED}");b("{other}","{PUBLISHABLE}")'], SITE).supabase == {HOSTED: None, other: None}
    assert SUPABASE_ANON not in find_databases([f'a("{HOSTED}","{SUPABASE_ANON}")'], SITE).supabase.values()  # says it's for another project
    assert find_databases([f'a("{HOSTED}","{PUBLISHABLE}")'], SITE).supabase == {HOSTED: PUBLISHABLE}

