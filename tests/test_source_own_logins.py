"""Projects that check passwords with Node's crypto or Python's hashlib, and keep their login check in a variable."""

import time

import pytest
from test_source_helpers import look

LIMIT, TIMING = "source-login-limit", "source-login-timing"

# -- TabSplit's own code ----------------------------------------------------------------------

CRYPTO = """
import { createHash, randomBytes, scryptSync, timingSafeEqual } from 'node:crypto';
export function hashPassword(password: string): string {
  const salt = randomBytes(16);
  return `${salt.toString('hex')}:${scryptSync(password, salt, 64).toString('hex')}`;
}
export function verifyPassword(password: string, stored: string): boolean {
  const [salt = '', hash = ''] = stored.split(':');
  const expected = Buffer.from(hash, 'hex');
  const actual = scryptSync(password, Buffer.from(salt, 'hex'), 64);
  return expected.length === actual.length && timingSafeEqual(expected, actual);
}
export const hashToken = (token: string): string => createHash('sha256').update(token).digest('hex');
"""
HTTP = """
import { hashToken } from './crypto.js';
export class HttpError extends Error {}
export function parse(schema, value) {
  const result = schema.safeParse(value);
  if (!result.success) throw new HttpError(400, 'Check what you entered.');
  return result.data;
}
export function requireUser(db: Db) {
  return (req: Request, res: Response, next: NextFunction) => {
    const token = readSessionToken(req);
    const row = token && db.prepare('SELECT users.* FROM sessions WHERE token_hash = ?').get(hashToken(token));
    if (!row) throw new HttpError(401, 'Log in to continue.');
    res.locals.user = row;
    next();
  };
}
export function noteUser(db: Db) {
  return (req: Request, res: Response, next: NextFunction) => {
    res.locals.user = getUser(db, req.session);
    next();
  };
}
"""
ACCOUNT = """
import { Router } from 'express';
import { hashPassword, verifyPassword } from '../crypto.js';
import { HttpError, noteUser, parse, requireUser } from '../http.js';
function findByEmail(db: Db, address: string) {
  return db.prepare('SELECT * FROM users WHERE email = ?').get(address) as (UserRow & { password_hash: string }) | undefined;
}
export function accountRoutes(db: Db): Router {
  const router = Router();
  const signedIn = requireUser(db);

  router.post('/auth/signup', (req, res) => {
    const body = parse(signupBody, req.body);
    db.prepare('INSERT INTO users (email, password_hash) VALUES (?, ?)').run(body.email, hashPassword(body.password));
    res.status(201).json({ ok: true });
  });
  router.post('/auth/login', (req, res) => {
    const body = parse(loginBody, req.body);
    const row = findByEmail(db, body.email);
    if (!row || !verifyPassword(body.password, row.password_hash)) {
      throw new HttpError(401, 'That email and password do not match.');
    }
    res.json({ id: row.id });
  });
  router.get('/me', signedIn, (_req, res) => {
    res.json(res.locals.user);
  });
  router.patch('/me', signedIn, (req, res) => {
    const body = parse(changes, req.body);
    db.prepare('UPDATE users SET name = ? WHERE id = ?').run(body.name, res.locals.user.id);
    res.json({ ok: true });
  });
  return router;
}
"""
APP = """
import express from 'express';
import { accountRoutes } from './routes/account.js';
export function createApp(db: Db) {
  const app = express();
  app.use('/api', accountRoutes(db));
  return app;
}
"""
TABSPLIT = {"server/app.ts": APP, "server/crypto.ts": CRYPTO, "server/http.ts": HTTP, "server/routes/account.ts": ACCOUNT}


def found(result, *rules):
    return sorted(f"{f['rule_id']} {f['evidence'][0]['value']}" for f in result["findings"] if not rules or f["rule_id"] in rules)


def check(result, check_id):
    return next(c for c in result["checks"] if c["id"] == check_id)


def test_tabsplit(tmp_path):
    """Its two real login problems, and nothing about the two routes that do need a login."""
    result = look(tmp_path, TABSPLIT)
    assert found(result) == ["SOURCE-005 POST /auth/login", "SOURCE-008 POST /auth/login"]
    assert not any("found no code here that checks a password" in note for c in result["checks"] for note in c["notes"])


def test_tabsplit_with_both_problems_fixed(tmp_path):
    account = ACCOUNT.replace("const signedIn = requireUser(db);", "const signedIn = requireUser(db);\n  const slow = rateLimit({ limit: 5 });")
    account = account.replace("'/auth/login', (req", "'/auth/login', slow, (req").replace(
        "if (!row || !verifyPassword(body.password, row.password_hash))",
        "const fits = verifyPassword(body.password, row?.password_hash ?? NOBODY);\n    if (!row || !fits)",
    )
    result = look(tmp_path, {**TABSPLIT, "server/routes/account.ts": account})
    assert found(result) == []
    assert check(result, LIMIT)["status"] == check(result, TIMING)["status"] == "passed"


# -- password checks a project wrote itself ---------------------------------------------------

JS_CHECKS = {
    "pbkdf2, compared as text": "function check(password, stored) {\n  const [salt, hash] = stored.split(':');\n  return crypto.pbkdf2Sync(password, salt, 1e5, 64, 'sha512').toString('hex') === hash;\n}",
    "promisify": "const derive = promisify(scrypt);\nasync function check(password, stored) {\n  const [salt, hash] = stored.split('.');\n  const made = (await derive(password, salt, 64)) as Buffer;\n  return timingSafeEqual(Buffer.from(hash, 'hex'), made);\n}",
    "a callback": "function check(password, stored) {\n  return new Promise((resolve, reject) => {\n    crypto.scrypt(password, stored.salt, 64, (error, key) => {\n      if (error) return reject(error);\n      resolve(crypto.timingSafeEqual(key, stored.hash));\n    });\n  });\n}",
    "a promise around a callback": "async function check(password, stored) {\n  const key = await new Promise((resolve, reject) => scrypt(password, stored.salt, 64, (e, k) => (e ? reject(e) : resolve(k))));\n  return key.equals(stored.hash);\n}",
    "a helper that makes the hash": "const makeHash = (password, salt) => scryptSync(password, salt, 64).toString('hex');\nfunction check(password, stored) {\n  return makeHash(password, stored.salt) === stored.hash;\n}",
    "a comparison of its own": "function same(a, b) {\n  let different = a.length ^ b.length;\n  for (let i = 0; i < a.length; i++) different |= a[i] ^ b[i];\n  return different === 0;\n}\nfunction check(password, stored) {\n  const made = scryptSync(password, stored.salt, 64);\n  return same(made, stored.hash);\n}",
    "argon2 in newer Node": "function check(password, stored) {\n  const made = crypto.argon2Sync('argon2id', { message: password, nonce: stored.salt, parallelism: 4, tagLength: 64, memory: 65536, passes: 3 });\n  return crypto.timingSafeEqual(made, stored.hash);\n}",
}  # fmt: skip
JS_ROUTE = """
import crypto, { scrypt, scryptSync, timingSafeEqual } from 'node:crypto';
import { promisify } from 'node:util';
app.post('/api/login', async (req, res) => {
  const { email, password } = Login.parse(req.body);
  const user = await find(email);
  LINE
  res.json({ id: user.id });
});
"""


@pytest.mark.parametrize("name", JS_CHECKS)
def test_password_checks_built_on_nodes_crypto(tmp_path, name):
    early = JS_ROUTE.replace("LINE", "if (!user || !(await check(password, user))) return res.status(401).end();") + JS_CHECKS[name]
    assert found(look(tmp_path, {"a.ts": early})) == ["SOURCE-005 POST /api/login", "SOURCE-008 POST /api/login"]


@pytest.mark.parametrize("name", JS_CHECKS)
def test_safe_password_checks_built_on_nodes_crypto(tmp_path, name):
    safe = JS_ROUTE.replace("LINE", "const fits = await check(password, user ?? NOBODY);\n  if (!user || !fits) return res.status(401).end();") + JS_CHECKS[name]
    result = look(tmp_path, {"a.ts": safe.replace("'/api/login', async", "'/api/login', rateLimit({ limit: 5 }), async")})
    assert found(result) == [] and check(result, LIMIT)["status"] == check(result, TIMING)["status"] == "passed"


@pytest.mark.parametrize(
    "body, early",
    [
        ("if (!user) return no(res); const made = scryptSync(password, user.salt, 64); if (!timingSafeEqual(made, user.hash)) return no(res);", True),
        ("const [salt, hash] = (user?.password ?? NOBODY).split(':'); const made = scryptSync(password, salt, 64); if (!user || !timingSafeEqual(made, Buffer.from(hash, 'hex'))) return no(res);", False),
        ("if (!user) { scryptSync(password, 'stand-in', 64); return no(res); } const made = scryptSync(password, user.salt, 64); if (!timingSafeEqual(made, user.hash)) return no(res);", False),
        ("const made = scryptSync(password, user ? user.salt : 'x', 64).toString('hex'); if (!user || made !== user.hash) return no(res);", False),
    ],
)  # fmt: skip
def test_timing_when_the_hash_is_made_in_the_route(tmp_path, body, early):
    code = f"import {{ scryptSync, timingSafeEqual }} from 'crypto';\napp.post('/login', async (req, res) => {{ const {{ email, password }} = S.parse(req.body); const user = await find(email); {body} res.json(1); }});"
    result = look(tmp_path, {"a.js": code})
    assert found(result) == ["SOURCE-005 POST /login"] + ["SOURCE-008 POST /login"] * early


PY_CHECKS = {
    "scrypt": "import hashlib\nimport hmac\n\ndef check(password, stored):\n    made = hashlib.scrypt(password.encode(), salt=stored.salt, n=16384, r=8, p=1)\n    return hmac.compare_digest(made, stored.hash)\n",
    "pbkdf2, imported by name": "from hashlib import pbkdf2_hmac\nfrom secrets import compare_digest\n\ndef check(password, stored):\n    salt, _, expected = stored.password.partition('$')\n    return compare_digest(pbkdf2_hmac('sha256', password.encode(), salt.encode(), 600_000).hex(), expected)\n",
    "compared with ==": "import hashlib\n\ndef make(password, salt):\n    return hashlib.pbkdf2_hmac('sha256', password.encode(), salt, 600_000)\n\ndef check(password, stored):\n    return make(password, stored.salt) == stored.hash\n",
    "over several lines": "import base64\nimport hashlib\nimport hmac\n\ndef check(password, stored):\n    made = hashlib.scrypt(\n        password.encode(),\n        salt=stored.salt,\n        n=16384, r=8, p=1,\n    )\n    text = base64.b64encode(made).decode()\n    if not hmac.compare_digest(\n        text,\n        stored.hash,\n    ):\n        return False\n    return True\n",
}  # fmt: skip


@pytest.mark.parametrize("name", PY_CHECKS)
def test_password_checks_built_on_hashlib(tmp_path, name):
    route = "from app.security import check, NOBODY\n\n@app.post('/login')\ndef login(form: Login):\n    user = find(form.email)\n    LINE\n        raise HTTPException(401)\n    return user.id\n"
    files = {"app/security.py": PY_CHECKS[name] + "\nNOBODY = Stored()\n", "app/main.py": route.replace("LINE", "if user is None or not check(form.password, user):")}
    assert found(look(tmp_path, files)) == ["SOURCE-005 POST /login", "SOURCE-008 POST /login"]
    files["app/main.py"] = route.replace("LINE", "fits = check(form.password, user or NOBODY)\n    if user is None or not fits:").replace("\n@app", "\nlimiter = Limiter(key_func=get_remote_address)\n\n@app").replace("def login", "@limiter.limit('5/minute')\ndef login")
    result = look(tmp_path, files)
    assert found(result) == [] and check(result, LIMIT)["status"] == check(result, TIMING)["status"] == "passed"


@pytest.mark.parametrize(
    "files",
    [
        {"a.js": "app.post('/login', async (req, res) => { const { email, password } = S.parse(req.body); const user = await find(email); if (!user) return no(res); if (createHash('sha256').update(user.salt + password).digest('hex') !== user.hash) return no(res); res.json(1); });"},
        {"a.py": "import hashlib\n\n@app.post('/login')\ndef login(form: Login):\n    user = find(form.email)\n    if user is None:\n        raise HTTPException(401)\n    if hashlib.sha256(form.password.encode()).hexdigest() != user.hash:\n        raise HTTPException(401)\n    return user.id\n"},
    ],
    ids=["node", "python"],
)  # fmt: skip
def test_a_fast_hash_is_a_password_check_without_a_slow_part_to_skip(tmp_path, files):
    assert found(look(tmp_path, files)) == ["SOURCE-005 POST /login"]


@pytest.mark.parametrize(
    "code",
    [
        # the shop signs what it sends
        "app.post('/hook', (req, res) => { const made = createHmac('sha256', SECRET).update(req.body).digest(); if (!timingSafeEqual(made, Buffer.from(req.get('x-sig'), 'hex'))) return res.status(403).end(); res.json(add(S.parse(req.body))); });",
        # a login token isn't a password
        "app.post('/session/check', (req, res) => { const { token } = S.parse(req.body); if (createHash('sha256').update(token).digest('hex') !== stored(req)) return res.status(401).end(); res.json(1); });",
        "app.post('/reset', (req, res) => { const { resetPasswordToken } = S.parse(req.body); if (createHash('sha256').update(resetPasswordToken).digest('hex') !== stored(req)) return res.status(401).end(); res.json(1); });",
        # signing up makes a hash and compares other things
        "app.post('/register', (req, res) => { const { email, password } = S.parse(req.body); const hash = scryptSync(password, salt(), 64); const { changes } = insert(email, hash); if (changes === 0 || email === OWNER) return res.status(409).end(); res.json(1); });",
        # a key to lock a file with
        "app.post('/lock', (req, res) => { const { password } = S.parse(req.body); const key = scryptSync(password, SALT, 32); if (key.length !== 32 || key === null) throw new Error(); res.json(lock(createCipheriv('aes-256-gcm', key, iv()))); });",
    ],
    ids=["signature", "token", "reset", "register", "encryption"],
)  # fmt: skip
def test_other_uses_of_the_same_functions_are_not_logins(tmp_path, code):
    result = look(tmp_path, {"a.js": "import { createHash, createHmac, scryptSync, timingSafeEqual } from 'crypto';\n" + code})
    assert found(result, "SOURCE-005", "SOURCE-008") == []
    assert check(result, LIMIT)["status"] == check(result, TIMING)["status"] == "nothing_to_check"


# -- a login whose password check can't be found ----------------------------------------------


@pytest.mark.parametrize(
    "files",
    [
        {"a.js": "import { vault } from '@acme/vault';\napp.post('/auth/login', async (req, res) => { const { email, password } = S.parse(req.body); res.json(await vault.open(email, password)); });"},
        {"a.js": "app.post('/login', (req, res) => { const { email, password } = S.parse(req.body); const user = db.prepare('select * from users where email = ? and password = ?').get(email, md5(password)); res.json(user.id); });"},
        {"a.js": "app.post('/login', passport.authenticate('local'), (req, res) => res.json(req.user));"},
        {"a.py": "@app.route('/login', methods=['GET', 'POST'])\ndef login():\n    form = LoginForm()\n    return ldap_bind(form.name.data, form.password.data)\n"},
        {"app/api/sessions/route.ts": "export async function POST(r) { const { email, password } = S.parse(await r.json()); return Response.json(await backend.start(email, password)); }"},
    ],
    ids=["package", "in the query", "passport", "flask", "sessions"],
)  # fmt: skip
def test_a_login_wapt_cannot_follow_is_not_called_missing(tmp_path, files):
    result = look(tmp_path, files)
    assert found(result, "SOURCE-005", "SOURCE-008") == []
    for name in (LIMIT, TIMING):
        entry = check(result, name)
        assert entry["status"] == "partly_checked" and entry["undecided"] == entry["looked_at"] != []
        assert "couldn't tell" in entry["gaps"][0] and entry["notes"] == []


def test_a_visible_limit_counts_even_if_the_password_check_is_not_found(tmp_path):
    code = "app.post('/login', rateLimit({ limit: 5 }), async (req, res) => { const { email, password } = S.parse(req.body); res.json(await vault.open(email, password)); });"
    result = look(tmp_path, {"a.js": code})
    assert (check(result, LIMIT)["status"], check(result, TIMING)["status"]) == ("passed", "partly_checked")


def test_one_login_is_found_and_another_is_not(tmp_path):
    code = "app.post('/admin/login', async (req, res) => { const { password } = S.parse(req.body); res.json(await vault.open(password)); });"
    result = look(tmp_path, {**TABSPLIT, "server/admin.ts": code})
    assert "SOURCE-005 POST /auth/login" in found(result)
    assert "POST /admin/login" in check(result, LIMIT)["gaps"][0]


@pytest.mark.parametrize(
    "files",
    [
        {"app/api/login/route.ts": "export async function POST(r) { const b = S.parse(await r.json()); return supabase.auth.signInWithPassword(b); }"},
        {"a.js": "app.get('/login', (req, res) => res.render('login'));"},
        {"a.py": "@app.get('/login')\ndef page(request: Request):\n    return templates.TemplateResponse(request, 'login.html')\n"},
        {"a.js": "app.post('/sessions', (req, res) => { const { room } = S.parse(req.body); res.json(book(room)); });"},
        {"a.js": "app.post('/logout', (req, res) => res.json(end(req)));"},
    ],
    ids=["supabase", "a page", "a page in python", "another kind of session", "logout"],
)  # fmt: skip
def test_no_password_check_is_expected_here(tmp_path, files):
    result = look(tmp_path, files)
    assert check(result, LIMIT)["status"] == check(result, TIMING)["status"] == "nothing_to_check"
    assert "found no code here that checks a password" in check(result, LIMIT)["notes"][0]


# -- a login check that is kept in a variable first ---------------------------------------------

GUARDS = {"http.js": HTTP.replace(": Db", "").replace(": Request", "").replace(": Response", "").replace(": NextFunction", ""), "crypto.js": "export const hashToken = (t) => t;"}
ROUTES = """
import { noteUser, requireUser } from './http.js';
export function routes(db) {
  const router = Router();
  STORED
  router.get('/me', signedIn, (req, res) => { res.json(res.locals.user); });
  return router;
}
"""


@pytest.mark.parametrize(
    "stored, reported",
    [
        ("const signedIn = requireUser(db);", False),
        ("const checkUser = requireUser(db);\n  const signedIn = checkUser;", False),
        ("const signedIn = [requireUser(db), audit];", False),
        ("const signedIn = noteUser(db);", True),
        ("const signedIn = (req, res, next) => next();", True),
        ("const signedIn = pickOne(db);", True),
    ],
)
def test_a_login_check_in_a_variable(tmp_path, stored, reported):
    result = look(tmp_path, {**GUARDS, "a.js": ROUTES.replace("STORED", stored)})
    assert found(result, "SOURCE-001") == ["SOURCE-001 GET /me"] * reported


def test_the_name_alone_proves_nothing(tmp_path):
    code = ROUTES.replace("STORED", "const requireAuth = noteUser(db);").replace("'/me', signedIn", "'/me', requireAuth")
    assert found(look(tmp_path, {**GUARDS, "a.js": code}), "SOURCE-001") == ["SOURCE-001 GET /me"]


def test_two_functions_can_use_the_same_name_for_different_things(tmp_path):
    safe, unsafe = ROUTES.replace("STORED", "const signedIn = requireUser(db);"), ROUTES.replace("STORED", "const signedIn = noteUser(db);")
    second = unsafe[unsafe.index("export") :].replace("routes(db)", "more(db)").replace("/me", "/people")
    assert found(look(tmp_path, {**GUARDS, "a.js": safe + second}), "SOURCE-001") == ["SOURCE-001 GET /people"]
    first = safe[safe.index("export") :].replace("routes(db)", "more(db)").replace("/me", "/people")
    assert found(look(tmp_path / "other", {**GUARDS, "a.js": unsafe + first}), "SOURCE-001") == ["SOURCE-001 GET /me"]


def test_the_nearest_variable_with_that_name_counts(tmp_path):
    code = "import { noteUser, requireUser } from './http.js';\nconst signedIn = requireUser(database);\n" + ROUTES.split("\n", 2)[2].replace("STORED", "const signedIn = noteUser(db);")
    assert found(look(tmp_path, {**GUARDS, "a.js": code}), "SOURCE-001") == ["SOURCE-001 GET /me"]


def test_a_stored_check_can_be_added_to_the_whole_router(tmp_path):
    code = ROUTES.replace("STORED", "const guard = requireUser(db);\n  router.use(guard);").replace("signedIn, ", "")
    assert found(look(tmp_path, {**GUARDS, "a.js": code}), "SOURCE-001") == []


def test_a_stored_router_does_not_protect_the_routes_after_it(tmp_path):
    """The routes in it check for a login. That says nothing about the ones that are added to the app later."""
    code = ROUTES.replace("STORED", "const signedIn = requireUser(db);") + (
        "export function createApp(db) {\n  const app = express();\n  const account = routes(db);\n  app.use('/api', account);\n"
        "  app.get('/api/people', (req, res) => { res.json(list(db)); });\n  return app;\n}\n"
    )
    assert found(look(tmp_path, {**GUARDS, "a.js": code}), "SOURCE-001") == ["SOURCE-001 GET /api/people"]
    direct = code.replace("const account = routes(db);\n  app.use('/api', account)", "app.use('/api', routes(db))")
    assert found(look(tmp_path / "other", {**GUARDS, "a.js": direct}), "SOURCE-001") == ["SOURCE-001 GET /api/people"]


def test_a_value_inside_the_route_is_not_mistaken_for_a_check(tmp_path):
    code = ROUTES.replace("STORED", "const row = requireUser(db);").replace("signedIn, (req, res) => {", "(req, res) => { const row = list(db); log(row);")
    assert found(look(tmp_path, {**GUARDS, "a.js": code}), "SOURCE-001") == ["SOURCE-001 GET /me"]


@pytest.mark.parametrize("stops, reported", [(True, False), (False, True)])
def test_a_stored_decorator_in_python(tmp_path, stops, reported):
    guard = "        if g.user is None:\n            abort(401)\n" if stops else ""
    files = {
        "guards.py": f"def needs_login(db):\n    def wrap(view):\n        def checked(*args):\n            g.user = db.get(session.get('user_id'))\n{guard.replace('        ', '            ', 1)}            return view(*args)\n        return checked\n    return wrap\n",
        "routes.py": "from guards import needs_login\n\ndef make(db):\n    bp = Blueprint('a', __name__)\n    signed_in = needs_login(db)\n\n    @bp.get('/me')\n    @signed_in\n    def me():\n        return show(g.user)\n\n    return bp\n",
    }
    assert found(look(tmp_path, files), "SOURCE-001") == ["SOURCE-001 GET /me"] * reported


@pytest.mark.parametrize(
    "piece",
    [
        "const NAME = scryptSync(password, 'a', 64);\n", "const NAME = scryptSync(password, a, 64).equals(NAME);\n", "const a = a;\n", "a === b;\n", "if (scryptSync(password, a, 64) === a) return a;\n",
        "{ const a = 1; a(a); }\n", "createHash('a').update(", "scryptSync(password, (error, key) => ", "a === (", "=== ", "a.equals(", "timingSafeEqual(scryptSync(password, ", "x ", ") ", "a === f(NAME) || ",
    ],
)  # fmt: skip
@pytest.mark.parametrize("inside", [False, True])
def test_hostile_code_does_not_slow_it_down(tmp_path, piece, inside):
    text = "".join(piece.replace("NAME", f"a{number}") for number in range(200_000 // len(piece)))
    route = "app.post('/login', (req, res) => { const key = scryptSync(req.body.password, 'a', 64);\nBODY });\n"
    start = time.process_time()
    look(tmp_path, {"a.js": route.replace("BODY", text) if inside else route.replace("BODY", "") + text})
    assert time.process_time() - start < 5


@pytest.mark.parametrize("piece", ["    NAME = hashlib.scrypt(password)\n", "    a = a\n", "    if hashlib.scrypt(password) == a:\n        return a\n", "    def NAME(a):\n        a = 1\n", "    a == (\n"])
def test_hostile_python_does_not_slow_it_down(tmp_path, piece):
    text = "".join(piece.replace("NAME", f"a{number}") for number in range(200_000 // len(piece)))
    start = time.process_time()
    look(tmp_path, {"a.py": f"import hashlib\n\n@app.post('/login')\ndef login(password: str):\n{text}"})
    assert time.process_time() - start < 5
