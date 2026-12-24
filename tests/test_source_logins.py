"""Login routes, login cookies and CORS settings in source code."""

import pytest
from test_source_helpers import look


def ids(tmp_path, files, *rules):
    result = look(tmp_path, files)
    return sorted(f["rule_id"] for f in result["findings"] if f["rule_id"] in rules), result


def status(result, check_id):
    return next(c for c in result["checks"] if c["id"] == check_id)["status"]


LOGIN = """
import bcrypt from "bcryptjs";
import { rateLimit } from "express-rate-limit";
const slow = rateLimit({ windowMs: 60000, limit: 5 });
const DUMMY = "$2b$12$notarealhash";
app.post("/api/login", slow, async (req, res) => {
  const { email, password } = Login.parse(req.body);
  const user = await findUser(email);
  const ok = await bcrypt.compare(password, user?.hash ?? DUMMY);
  if (!user || !ok) return res.status(401).json({ error: "Wrong email or password" });
  res.cookie("sid", newSession(user), { httpOnly: true, sameSite: "lax", secure: process.env.NODE_ENV === "production" });
  res.json({ ok });
});
"""


def test_a_careful_login_is_quiet(tmp_path):
    found, result = ids(tmp_path, {"server.js": LOGIN}, "SOURCE-005", "SOURCE-006", "SOURCE-007", "SOURCE-008")
    assert found == []
    assert {status(result, name) for name in ("source-login-limit", "source-login-cookie", "source-login-timing")} == {"passed"}
    assert status(result, "source-cors") == "nothing_to_check"


def test_projects_without_a_login_have_nothing_to_check(tmp_path):
    _, result = ids(tmp_path, {"server.js": 'app.get("/api/x", (req, res) => res.json(1));'})
    for name in ("source-login-limit", "source-login-cookie", "source-login-timing", "source-cors"):
        assert status(result, name) == "nothing_to_check"


# -- limits ---------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "files, caught",
    [
        ({"server.js": LOGIN.replace(", slow, async", ", async")}, True),
        ({"server.js": LOGIN.replace(", slow, async", ", guard, async") + 'import { guard } from "./limits.js";', "limits.js": 'import { rateLimit } from "express-rate-limit";\nexport const guard = rateLimit({ limit: 5 });'}, False),
        # A good name isn't a limit.
        ({"server.js": LOGIN.replace(", slow, async", ", rateLimiter, async") + "function rateLimiter(req, res, next) { next(); }"}, True),
        ({"server.js": LOGIN.replace(", slow, async", ", async").replace("app.post(", 'app.use("/api", slow);\napp.post(')}, False),
        ({"server.js": LOGIN.replace(", slow, async", ", async").replace("app.post(", 'app.use("/uploads", slow);\napp.post(')}, True),
        ({"server.js": LOGIN.replace(", slow, async", ", async").replace("const ok =", "if (user?.failedAttempts > 5) return res.status(429).end();\n  const ok =")}, False),
        ({"app/api/login/route.ts": 'import { compare } from "bcrypt";\nexport async function POST(r) { const b = S.parse(await r.json()); const u = await find(b.email); const ok = await compare(b.password, u?.hash ?? X); return done(ok); }'}, True),
        ({"main.py": "@app.post('/login')\ndef login(form: Login):\n    user = find(form.email)\n    if not pwd_context.verify(form.password, user.hash if user else DUMMY):\n        raise HTTPException(401)\n"}, True),
        ({"main.py": "limiter = Limiter(key_func=ip)\n\n@app.post('/login')\n@limiter.limit('5/minute')\ndef login(form: Login):\n    user = find(form.email)\n    if not pwd_context.verify(form.password, user.hash if user else DUMMY):\n        raise HTTPException(401)\n"}, False),
        ({"main.py": "limiter = Limiter(key_func=ip, default_limits=['50/hour'])\n@app.post('/login')\ndef login():\n    data = Login(**request.get_json())\n    return check_password_hash(find(data).hash, data.password)\n"}, False),
        # A service such as Supabase checks the password and has its own limits.
        ({"app/api/login/route.ts": "export async function POST(r) { const b = S.parse(await r.json()); return supabase.auth.signInWithPassword(b); }"}, False),
        # Changing a password needs a login already.
        ({"server.js": LOGIN.replace(", slow, async", ", requireUser, async").replace("/api/login", "/api/change-password")}, False),
    ],
)  # fmt: skip
def test_login_limits(tmp_path, files, caught):
    assert ids(tmp_path, files, "SOURCE-005")[0] == ["SOURCE-005"] * caught


# -- cookies --------------------------------------------------------------------------------

GOOD = '{ httpOnly: true, sameSite: "lax", secure: isLive }'


@pytest.mark.parametrize(
    "code, missing",
    [
        (f'res.cookie("sid", id, {GOOD});', None),
        ('res.cookie("sid", id);', "HttpOnly, SameSite, Secure"),
        ('res.cookie("sid", id, { httpOnly: true, secure: true });', "SameSite"),
        ('res.cookie("sid", id, { httpOnly: true, sameSite: "none", secure: true });', "SameSite"),
        ('res.cookie("sid", id, { httpOnly: false, sameSite: "lax", secure: true });', "HttpOnly"),
        ('res.cookie("sid", id, { httpOnly: true, sameSite: "strict" });', "Secure"),
        ('res.cookie("theme", "dark");', None),
        ('res.cookie("csrf_token", t, { sameSite: "lax", secure: true });', None),
        ('res.cookie("sid", "", { maxAge: 0 });', None),
        (f'const options = {GOOD};\nconst NAME = "app_session";\nfunction f(res) {{ res.cookie(NAME, id, {{ ...options, maxAge: 5 }}); }}', None),
        ('const NAME = "app_session";\nfunction f(res) { const opts = { httpOnly: true };\n res.cookie(NAME, id, opts); }', "SameSite, Secure"),
        (f'const cookieStore = await cookies();\ncookieStore.set("session", token, {GOOD});', None),
        ('(await cookies()).set("session", token, { httpOnly: true });', "SameSite, Secure"),
        ('response.cookies.set({ name: "session", value: token, httpOnly: true, sameSite: "lax" });', "Secure"),
        ('setCookie(c, "auth_token", token, { httpOnly: true, sameSite: "Lax", secure: true });', None),
        ('setCookie(c, "auth_token", token);', "HttpOnly, SameSite, Secure"),
        ('app.use(session({ secret, cookie: { maxAge: 5 } }));', "SameSite, Secure"),
        ('app.use(session({ secret, cookie: { sameSite: "lax", secure: isLive } }));', None),
        ('res.setHeader("Set-Cookie", `session=${id}; Path=/; HttpOnly`);', "SameSite, Secure"),
        ('res.setHeader("Set-Cookie", `session=${id}; Path=/; HttpOnly; Secure; SameSite=Lax`);', None),
        # The Supabase helper passes on what the library decided.
        ("all.forEach(({ name, value, options }) => cookieStore.set(name, value, options));", None),
        ("const seen = new Map(); seen.set('session', token);", None),
    ],
)  # fmt: skip
def test_login_cookies_in_javascript(tmp_path, code, missing):
    result = look(tmp_path, {"server.js": code})
    found = [f for f in result["findings"] if f["rule_id"] == "SOURCE-006"]
    assert [f["evidence"][1]["value"] for f in found] == ([missing] if missing else [])


@pytest.mark.parametrize(
    "code, missing",
    [
        ('response.set_cookie("session", token, httponly=True, samesite="lax", secure=settings.live)', None),
        ('response.set_cookie("session", token)', "HttpOnly, SameSite, Secure"),
        ('response.set_cookie(key="access_token", value=token, httponly=True)', "SameSite, Secure"),
        ('app.add_middleware(SessionMiddleware, secret_key=key)', "Secure"),
        ('app.add_middleware(SessionMiddleware, secret_key=key, https_only=True, same_site="none")', "SameSite"),
        ('app.add_middleware(SessionMiddleware, secret_key=key, https_only=True)', None),
        ('from fastapi import Response\n\ndef go(response):\n    response.set_cookie("session", token, httponly=True, secure=True)', None),
        ('from flask import session\n\ndef go():\n    session["user"] = 1', "SameSite, Secure"),
        ('from flask import session\napp.config.update(SESSION_COOKIE_SECURE=True, SESSION_COOKIE_SAMESITE="Lax")\n\ndef go():\n    session["user"] = 1', None),
    ],
)  # fmt: skip
def test_login_cookies_in_python(tmp_path, code, missing):
    result = look(tmp_path, {"main.py": code + "\n"})
    found = [f for f in result["findings"] if f["rule_id"] == "SOURCE-006"]
    assert [f["evidence"][1]["value"] for f in found] == ([missing] if missing else [])


# -- CORS -----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "name, code, caught",
    [
        ("a.js", "app.use(cors({ origin: true, credentials: true }));", True),
        ("a.js", 'app.use(cors({ origin: "*", credentials: true }));', True),
        ("a.js", "app.use(cors({ origin: (origin, done) => done(null, true), credentials: true }));", True),
        ("a.js", "app.use(cors({ origin: (origin, done) => done(null, ALLOWED.includes(origin)), credentials: true }));", False),
        ("a.js", "app.use(cors({ origin: true }));", False),
        ("a.js", "app.use(cors());", False),
        ("a.js", 'app.use(cors({ origin: "https://app.example", credentials: true }));', False),
        ("a.js", "app.use(cors({ origin: process.env.SITE, credentials: true }));", False),
        ("a.js", "const options = { origin: true, credentials: true };\napp.use(cors(options));", True),
        ("a.ts", 'return Response.json(d, { headers: { "Access-Control-Allow-Origin": request.headers.get("origin") ?? "*", "Access-Control-Allow-Credentials": "true" } });', True),
        ("a.js", 'res.setHeader("Access-Control-Allow-Origin", req.headers.origin);\nres.setHeader("Access-Control-Allow-Credentials", "true");', True),
        ("a.js", 'function f(req, res) {\n if (ALLOWED.includes(req.headers.origin)) {\n  res.setHeader("Access-Control-Allow-Origin", req.headers.origin);\n  res.setHeader("Access-Control-Allow-Credentials", "true"); } }', False),
        ("a.js", 'res.setHeader("Access-Control-Allow-Origin", "https://app.example");\nres.setHeader("Access-Control-Allow-Credentials", "true");', False),
        ("a.py", 'app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True)', True),
        ("a.py", 'origins = ["*"]\napp.add_middleware(CORSMiddleware, allow_origins=origins, allow_credentials=True)', True),
        ("a.py", 'app.add_middleware(CORSMiddleware, allow_origin_regex=".*", allow_credentials=True)', True),
        ("a.py", 'app.add_middleware(CORSMiddleware, allow_origins=["https://app.example"], allow_credentials=True, allow_methods=["*"])', False),
        ("a.py", 'app.add_middleware(CORSMiddleware, allow_origins=["*"])', False),
        ("a.py", "CORS(app, supports_credentials=True)", True),
        ("a.py", 'CORS(app, supports_credentials=True, origins=["https://app.example"])', False),
    ],
)  # fmt: skip
def test_cors_settings(tmp_path, name, code, caught):
    found, result = ids(tmp_path, {name: code + "\n"}, "SOURCE-007")
    assert found == ["SOURCE-007"] * caught and status(result, "source-cors") == ("findings" if caught else "passed")


# -- timing ---------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "body, caught",
    [
        ("const ok = await bcrypt.compare(password, user?.hash ?? DUMMY); if (!user || !ok) return no(res);", False),
        ("if (!user) return no(res); const ok = await bcrypt.compare(password, user.hash); if (!ok) return no(res);", True),
        ("if (!user) { log(); throw new Error(); } if (!(await bcrypt.compare(password, user.hash))) return no(res);", True),
        ("if (user === null) return no(res); const ok = await bcrypt.compare(password, user.hash);", True),
        ("if (!user) { await bcrypt.compare(password, DUMMY); return no(res); } const ok = await bcrypt.compare(password, user.hash);", False),
        ("if (!user || !(await bcrypt.compare(password, user.hash))) return no(res);", True),
        ("const ok = user && (await bcrypt.compare(password, user.hash)); if (!ok) return no(res);", True),
        ("const ok = user ? await bcrypt.compare(password, user.hash) : false;", True),
        ("if (!email || !password) return no(res); const ok = await bcrypt.compare(password, user?.hash ?? DUMMY);", False),
        ("const rows = await q(); if (rows.length === 0) return no(res); const found = rows[0]; const ok = await bcrypt.compare(password, found.hash);", True),
        ("const ok = await check(password, user); if (!ok) return no(res);", True),
    ],
)  # fmt: skip
def test_login_timing_in_javascript(tmp_path, body, caught):
    helper = "async function check(password, user) { if (!user) return false; return bcrypt.compare(password, user.hash); }\n"
    code = f'{helper}app.post("/login", limiter, async (req, res) => {{ const {{ email, password }} = S.parse(req.body); const user = await find(email); {body} }});'
    assert ids(tmp_path, {"server.js": code}, "SOURCE-008")[0] == ["SOURCE-008"] * caught


@pytest.mark.parametrize(
    "body, caught",
    [
        ("    if not verify(form.password, user.hash if user else DUMMY):\n        raise HTTPException(401)\n", False),
        ("    if user is None:\n        raise HTTPException(401)\n    if not verify(form.password, user.hash):\n        raise HTTPException(401)\n", True),
        ("    if not user or not verify(form.password, user.hash):\n        raise HTTPException(401)\n", True),
        ("    if not user:\n        verify(form.password, DUMMY)\n        raise HTTPException(401)\n    ok = verify(form.password, user.hash)\n", False),
    ],
)
def test_login_timing_in_python(tmp_path, body, caught):
    code = "from argon2 import PasswordHasher\nhasher = PasswordHasher()\n\ndef verify(password, stored):\n    return hasher.verify(stored, password)\n\n"
    code += f"@app.post('/login')\ndef login(form: Login, db: Db):\n    user = db.find(form.email)\n{body}    return user\n"
    assert ids(tmp_path, {"main.py": code}, "SOURCE-008")[0] == ["SOURCE-008"] * caught


def test_an_auth_js_password_login_is_a_login_too(tmp_path):
    code = 'export const { handlers } = NextAuth({ providers: [Credentials({\n    async authorize(c) {\n      const user = await find(c.email); if (!user) return null; return (await bcrypt.compare(c.password, user.hash)) ? user : null; } })] });'
    assert ids(tmp_path, {"auth.ts": code}, "SOURCE-005", "SOURCE-008")[0] == ["SOURCE-005", "SOURCE-008"]
