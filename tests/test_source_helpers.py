"""Source code mode follows the project's own helper functions, and judges them by what they do and not by their name."""

import time

import pytest
from helpers import settings_for

from wapt.source import run_source_scan

# TabSplit's shape: every route checks its input, through two helpers in another file.
VALIDATE = """
import { z } from "zod";
export class BadRequest extends Error {}
export function parse(schema, value) {
  const result = schema.safeParse(value);
  if (!result.success) throw new BadRequest(result.error.issues[0].message);
  return result.data;
}
export const idParam = (value) => parse(z.coerce.number().int().positive(), value);
"""
SESSION = """
import { db } from "./db.js";
export function requireUser(req, res, next) {
  const row = db.prepare("select * from sessions where id = ?").get(req.cookies.sid);
  if (!row) return res.status(401).json({ error: "Log in first" });
  req.user = row;
  next();
}
"""
GROUPS = """
import { Router } from "express";
import { parse, idParam } from "../lib/validate.js";
import { newGroup } from "../lib/schemas.js";
const router = Router();
router.post("/", (req, res) => { const group = parse(newGroup, req.body); res.json(save(group)); });
router.get("/:id", (req, res) => res.json(find(idParam(req.params.id))));
router.patch("/:id", async (req, res, next) => {
  const id = idParam(req.params.id);
  const { name } = parse(newGroup.partial(), req.body);
  res.json(rename(id, name));
});
export default router;
"""
APP = """
import express from "express";
import groups from "./routes/groups.js";
import { requireUser } from "./lib/session.js";
const app = express();
app.use(express.json());
app.use("/api/groups", requireUser, groups);
"""
TABSPLIT = {
    "server/app.js": APP, "server/routes/groups.js": GROUPS, "server/lib/validate.js": VALIDATE,
    "server/lib/session.js": SESSION, "server/lib/schemas.js": 'import { z } from "zod";\nexport const newGroup = z.object({ name: z.string() });',
}  # fmt: skip


def look(tmp_path, files):
    for name, text in files.items():
        path = tmp_path / "app" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, "utf-8")
    return run_source_scan(tmp_path / "app", settings_for(tmp_path)).result


def found(tmp_path, files, rule):
    return sorted(f["about"].split(" in ")[0] for f in look(tmp_path, files)["findings"] if f["rule_id"] == rule)


def swap(files, name, old, new):
    assert old in files[name]
    return {**files, name: files[name].replace(old, new)}


def test_tabsplit_has_no_false_alarms(tmp_path):
    result = look(tmp_path, TABSPLIT)
    assert result["findings"] == []
    statuses = {c["id"]: c["status"] for c in result["checks"]}
    assert statuses["source-auth"] == statuses["source-input"] == "passed"


@pytest.mark.parametrize(
    "old, new, expected",
    [
        # One route stops using the helper.
        ("parse(newGroup, req.body)", "req.body", ["POST /api/groups"]),
        ("const { name } = parse(newGroup.partial(), req.body);", "const { name } = req.body;", ["PATCH /api/groups/:id"]),
        ("const { name } = parse(newGroup.partial(), req.body);", "const { name } = JSON.parse(JSON.stringify(req.body));", ["PATCH /api/groups/:id"]),
        # Checking some other value doesn't count for this one.
        ("const group = parse(newGroup, req.body);", 'const group = req.body; parse(newGroup, { name: "x" });', ["POST /api/groups"]),
    ],
)
def test_a_real_missing_check_is_still_caught(tmp_path, old, new, expected):
    assert found(tmp_path, swap(TABSPLIT, "server/routes/groups.js", old, new), "SOURCE-002") == expected


def test_a_helper_called_parse_that_checks_nothing_does_not_count(tmp_path):
    lazy = "export function parse(schema, value) { return value; }\nexport const idParam = (value) => value;"
    result = found(tmp_path, {**TABSPLIT, "server/lib/validate.js": lazy}, "SOURCE-002")
    assert result == ["GET /api/groups/:id", "PATCH /api/groups/:id", "POST /api/groups"]


def test_a_helper_that_checks_a_different_parameter_does_not_count(tmp_path):
    odd = "export function parse(schema, value) { schema.safeParse(schema); return value; }\nexport const idParam = (value) => Number(value);"
    assert found(tmp_path, {**TABSPLIT, "server/lib/validate.js": odd}, "SOURCE-002") == ["PATCH /api/groups/:id", "POST /api/groups"]


def test_a_login_check_with_a_good_name_that_does_nothing_does_not_count(tmp_path):
    files = {**TABSPLIT, "server/lib/session.js": "export const requireUser = (req, res, next) => next();"}
    assert found(tmp_path, files, "SOURCE-001") == ["GET /api/groups/:id", "PATCH /api/groups/:id", "POST /api/groups"]


def test_a_router_mounted_without_its_login_check_is_caught(tmp_path):
    files = swap(TABSPLIT, "server/app.js", "requireUser, groups", "groups")
    assert len(found(tmp_path, files, "SOURCE-001")) == 3


@pytest.mark.parametrize(
    "how, files",
    [
        ("a re-export", {"server/lib/validate.js": 'export * from "./real.js";', "server/lib/real.js": VALIDATE}),
        ("a named re-export", {"server/lib/validate.js": 'export { check as parse, idParam } from "./real.js";',
                               "server/lib/real.js": VALIDATE.replace("function parse", "function check").replace("=> parse(", "=> check(")}),
        ("TypeScript", {"server/lib/validate.js": "", "server/lib/validate.ts": VALIDATE.replace(
            "parse(schema, value)", "parse<T extends z.ZodType>(schema: T, value: unknown): z.infer<T>", 1).replace("(value) =>", "(value: unknown): number =>")}),
        ("CommonJS", {"server/routes/groups.js": GROUPS.replace("import { parse, idParam } from \"../lib/validate.js\";",
                      'const { parse, idParam } = require("../lib/validate");')}),
        ("a namespace", {"server/routes/groups.js": GROUPS.replace("import { parse, idParam }", "import * as check").replace(
            "idParam(", "check.idParam(").replace("parse(newGroup", "check.parse(newGroup")}),
        ("an alias", {"server/routes/groups.js": GROUPS.replace("../lib/validate.js", "@/lib/validate")}),
    ],
)  # fmt: skip
def test_helpers_are_followed_through(tmp_path, how, files):
    files = {name: text for name, text in {**TABSPLIT, **files}.items() if text}
    assert look(tmp_path, files)["findings"] == [], how


ROUTE = 'import { requireUser } from "./session.js";\nimport { z } from "zod";\nconst app = make();\napp.use(requireUser);\n'


@pytest.mark.parametrize(
    "code, caught",
    [
        ('app.post("/a", (req, res) => { const body = req.body; const data = shape.safeParse(body); go(data); });', False),
        ('app.post("/a", (req, res) => { const { t } = req.body; if (typeof t !== "string" || t.length > 99) return; go(t); });', False),
        ('app.post("/a", (req, res) => { const { t } = req.body; if (!t) return; go(t); });', True),
        ('app.post("/a", validate(shape), (req, res) => go(req.body));\nconst validate = (s) => (req, res, next) => { req.body = s.parse(req.body); next(); };', False),
        ('app.post("/a", validate(shape), (req, res) => go(req.body));\nconst validate = (s) => (req, res, next) => { console.log(req.body); next(); };', True),
        ('app.post("/a", create);\nasync function create(req, res) { go(req.body); }', True),
        ('app.post("/a", create);\nasync function create(req, res) { go(shape.parse(req.body)); }', False),
        ('app.post("/a", (req, res) => go(read(req)));\nconst read = (r) => r.body;', True),
        ('app.post("/a", (req, res) => go(read(req)));\nconst read = (r) => shape.parse(r.body);', False),
        ('app.post("/a", (req, res) => go(qs.parse(req.body)));', True),
        ('app.get("/a", (req, res) => { const page = Number(req.query.page) || 1; go(page); });', False),
        ('app.get("/a/:id", (req, res) => { go(req.params.id); });', True),
        ('app.post("/a", zValidator("json", shape), (c) => go(c.req.valid("json")));', False),
        ('app.post("/a", async (c) => go(await c.req.json()));', True),
        ('// shape.parse(req.body)\napp.post("/a", (req, res) => go(req.body, "schema.parse"));', True),
    ],
)
def test_where_the_value_goes_decides(tmp_path, code, caught):
    result = found(tmp_path, {"server.js": ROUTE + code, "session.js": SESSION}, "SOURCE-002")
    assert bool(result) is caught


NEXT = {
    "lib/session.ts": 'export async function visitor() {\n const { data } = await supabase.auth.getUser();\n if (!data.user) return { denied: new Response("", { status: 401 }) };\n return { user: data.user };\n}',
    "lib/admin.ts": 'export const admin = () => createClient(URL, KEY, { auth: { persistSession: false } });',
    "app/api/a/route.ts": 'import { visitor } from "@/lib/session";\nexport async function GET() {\n const who = await visitor(); return who.denied ?? list(); }\nexport async function POST(request: Request) { const body = await request.json(); return save(body); }',
}  # fmt: skip


def test_each_next_method_is_judged_on_its_own(tmp_path):
    assert found(tmp_path, NEXT, "SOURCE-001") == ["POST /api/a"]
    assert found(tmp_path, NEXT, "SOURCE-002") == ["POST /api/a"]


def test_an_admin_client_is_not_a_login_check(tmp_path):
    files = {**NEXT, "app/api/a/route.ts": 'import { admin } from "@/lib/admin";\nexport async function GET() { return admin().from("a").select(); }'}
    assert found(tmp_path, files, "SOURCE-001") == ["GET /api/a"]


@pytest.mark.parametrize(
    "middleware, protects",
    [
        ("export default clerkMiddleware()", False),  # Clerk protects nothing until it's told to
        ("export default clerkMiddleware(async (auth, req) => { if (isPrivate(req)) await auth.protect() })", True),
        ('export async function middleware(r) { if (!r.cookies.get("session")) return NextResponse.redirect("/login") }', True),
        ("export async function middleware(r) { await supabase.auth.getUser(); return NextResponse.next() }", False),
    ],
)
def test_middleware_only_counts_if_it_can_turn_people_away(tmp_path, middleware, protects):
    result = look(tmp_path, {**NEXT, "middleware.ts": middleware})
    auth = next(c for c in result["checks"] if c["id"] == "source-auth")
    assert (auth["status"] == "partly_checked") is protects
    if protects:
        assert "POST /api/a" in auth["gaps"][0]


def test_the_route_that_sends_the_front_end_is_not_an_api_route(tmp_path):
    files = {"server.js": 'app.get("/{*page}", (req, res) => res.sendFile("index.html"));\napp.get("/api/people", (req, res) => res.json(all()));'}
    assert found(tmp_path, files, "SOURCE-001") == ["GET /api/people"]


@pytest.mark.parametrize(
    "piece",
    [
        'app.get("/a", (req, res) => { const a = req.body; go(a); });\n', "function f(a) { return f(a); }\n", "const a = (b) => a(b);\n", "((((", "{[(",
        'import { a } from "./server.js";\n', "app.use(", "app.use(a, b);\n", "`${", "/*", "'", "const a = b ? c : d\n", "a.b.c(", "const {", "=> ", "<a", "/a[",
    ],
)  # fmt: skip
@pytest.mark.parametrize("name", ["server.js", "app/api/a/route.ts"])
def test_hostile_code_does_not_slow_it_down(tmp_path, name, piece):
    start = time.process_time()
    look(tmp_path, {name: "export function GET(a) { return b(a) }\n" + (piece * 200_000)[:200_000]})
    assert time.process_time() - start < 5


@pytest.mark.parametrize("piece", ["@app.get('/a')\ndef f(a: dict):\n    f(request.json)\n", "def f(a):\n    g(a)\n", "((((", '"""', "a = b\n", "class A(A):\n  x\n", "from . import a\n"])
def test_hostile_python_does_not_slow_it_down(tmp_path, piece):
    start = time.process_time()
    look(tmp_path, {"main.py": (piece * 200_000)[:200_000]})
    assert time.process_time() - start < 5


FASTAPI = {
    "app/deps.py": "from typing import Annotated\nfrom fastapi import Depends, HTTPException, Request\n\ndef get_member(request: Request):\n    if not request.session.get('id'):\n        raise HTTPException(401)\n\nMember = Annotated[str, Depends(get_member)]\n",
    "app/schemas.py": "from pydantic import BaseModel\n\nclass NoteIn(BaseModel):\n    title: str\n",
    "app/routes.py": "from fastapi import APIRouter\nfrom app.deps import Member\nfrom app.schemas import NoteIn\n\nrouter = APIRouter(prefix='/notes')\n\n\n@router.post('')\ndef add(note: NoteIn, member: Member):\n    return save(note)\n",
    "app/main.py": "from fastapi import FastAPI\nfrom app import routes\n\napp = FastAPI()\napp.include_router(routes.router, prefix='/api')\n",
}  # fmt: skip


@pytest.mark.parametrize(
    "name, old, new, rule, expected",
    [
        ("app/routes.py", "", "", "SOURCE-001", []),
        ("app/routes.py", "", "", "SOURCE-002", []),
        ("app/routes.py", ", member: Member", "", "SOURCE-001", ["POST /api/notes"]),
        ("app/routes.py", "note: NoteIn", "note: dict", "SOURCE-002", ["POST /api/notes"]),
        ("app/routes.py", "note: NoteIn", "note: dict[str, Any] = Body()", "SOURCE-002", ["POST /api/notes"]),
        ("app/deps.py", "raise HTTPException(401)", "pass", "SOURCE-001", ["POST /api/notes"]),
    ],
)
def test_fastapi_dependencies_and_models(tmp_path, name, old, new, rule, expected):
    files = swap(FASTAPI, name, old, new) if old else FASTAPI
    assert found(tmp_path, files, rule) == expected


def test_a_login_check_on_the_whole_fastapi_router_counts(tmp_path):
    files = swap(FASTAPI, "app/routes.py", ", member: Member", "")
    files = swap(files, "app/main.py", "prefix='/api'", "prefix='/api', dependencies=[Depends(get_member)]")
    files = swap(files, "app/main.py", "from app import routes", "from app import routes\nfrom app.deps import get_member")
    assert found(tmp_path, files, "SOURCE-001") == []


def test_examples_inside_strings_are_not_routes(tmp_path):
    files = {"a.py": 'DOC = """\n@app.get("/a")\ndef a(x: dict):\n    pass\n"""\n', "b.js": 'const doc = `\napp.get("/a", (req, res) => go(req.body))`;'}
    assert look(tmp_path, files)["findings"] == []


def test_a_file_name_that_looks_like_a_secret_does_not_hide_the_route(tmp_path):
    assert found(tmp_path, {"api_key.py": "@app.get('/items')\ndef items():\n    return []\n"}, "SOURCE-001") == ["GET /items"]


FLASK = """
from flask import Flask, request
from forms import clean
app = Flask(__name__)

@app.route("/notes", methods=["POST"])
@login_required
def add():
    data = request.get_json()
    save(clean(data))

def unrelated(x):
    return Schema().load(x)
"""


def test_flask_helpers(tmp_path):
    good, bad = "def clean(data):\n    return NoteSchema().load(data)\n", "def clean(data):\n    return dict(data)\n"
    assert found(tmp_path / "good", {"app.py": FLASK, "forms.py": good}, "SOURCE-002") == []
    assert found(tmp_path / "bad", {"app.py": FLASK, "forms.py": bad}, "SOURCE-002") == ["POST /notes"]
