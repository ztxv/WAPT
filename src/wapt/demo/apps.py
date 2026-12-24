"""What the two demo apps answer. Read them side by side: each mistake has its fix below.

A route is a function that takes the request and returns a `Reply`.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field

from wapt.demo import fake_keys


@dataclass(frozen=True)
class Request:
    path: str
    headers: Mapping[str, str]
    secure: bool  # did it arrive over HTTPS?
    method: str = "GET"


@dataclass
class Reply:
    body: bytes | str = ""
    kind: str = "text/html; charset=utf-8"
    status: int = 200
    headers: list[tuple[str, str]] = field(default_factory=list)


App = Callable[[Request], Reply]

NOTES = [{"id": 1, "text": "Buy oat milk"}, {"id": 2, "text": "Call the dentist"}]


def _page(title: str, content: str, extra_head: str = "") -> str:
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}</title>
<link rel="stylesheet" href="/app.css">
{extra_head}
</head>
<body>
<nav><a href="/">Notes</a> <a href="/about">About</a> <a href="/login">Log in</a> <a href="/logout">Log out</a></nav>
<h1>{title}</h1>
{content}
<script type="module" src="/assets/app.js"></script>
</body>
</html>
"""


CSS = "body{font:1.1rem/1.6 system-ui,sans-serif;max-width:40rem;margin:3rem auto;padding:0 1rem}nav a{margin-right:1rem}"
LOGIN_FORM = '<p>This is a demo, so the form does nothing.</p><label>Email <input type="email"></label>'
SHOW_NOTES = """const list = document.querySelector("#notes");
if (list) {
  const notes = await (await fetch("/api/notes")).json();
  for (const note of notes) {
    const item = document.createElement("li");
    item.textContent = note.text;
    list.append(item);
  }
}
"""


# --------------------------------------------------------------------------------------------
# The insecure version
# --------------------------------------------------------------------------------------------


def insecure_app(request: Request) -> Reply:
    # MISTAKE: plain HTTP serves the whole app and never sends anyone to HTTPS.
    # MISTAKE: no security headers on any page.
    path = request.path

    if path == "/":
        content = '<p>A tiny notes app, built in a hurry.</p><ul id="notes"></ul>'
        # MISTAKE: the login cookie has none of its safety flags.
        return Reply(
            _page("Quick Notes", content),
            headers=[("Set-Cookie", "session_id=demo-session-value; Path=/"), ("Set-Cookie", "theme=light; Path=/; SameSite=Lax")],
        )
    if path == "/about":
        return Reply(_page("About Quick Notes", "<p>Made for testing WAPT.</p>"))
    if path == "/login":
        return Reply(_page("Log in", LOGIN_FORM))

    if path == "/api/notes":
        # MISTAKE: tells every website on the internet that it may read a logged-in user's notes.
        origin = request.headers.get("Origin")
        cors = [("Access-Control-Allow-Origin", origin), ("Access-Control-Allow-Credentials", "true")] if origin else []
        return Reply(json.dumps(NOTES), "application/json", headers=cors)
    if path == "/api/status":
        return Reply('{"status": "ok"}', "application/json", headers=[("Access-Control-Allow-Origin", "*")])

    if path == "/assets/app.js":
        # MISTAKE: secret keys in code that every visitor downloads. MISTAKE: points to a source map.
        script = f"""const config = {{
  stripeSecret: "{fake_keys.STRIPE_SECRET}",
  stripeTest: "{fake_keys.STRIPE_TEST_SECRET}",
  stripePublic: "{fake_keys.STRIPE_PUBLISHABLE}",
  openai: "{fake_keys.OPENAI}",
  mapsKey: "{fake_keys.GOOGLE}",
  supabaseAdmin: "{fake_keys.SUPABASE_SERVICE}",
  supabaseAnon: "{fake_keys.SUPABASE_ANON}",
  adminSecret: "{fake_keys.UNKNOWN_SECRET}",
}};
globalThis.appStatus = () => fetch("/api/status");
{SHOW_NOTES}//# sourceMappingURL=app.js.map
"""
        return Reply(script, "text/javascript")
    if path == "/assets/app.js.map":
        source_map = {"version": 3, "sources": ["../src/main.ts"], "sourcesContent": ["// original code"], "names": [], "mappings": "AAAA"}
        return Reply(json.dumps(source_map), "application/json")
    if path == "/app.css":
        return Reply(CSS, "text/css")

    # MISTAKE: private files were uploaded along with the site.
    if path == "/.env":
        lines = [f"DATABASE_URL={fake_keys.DATABASE_URL}", f"STRIPE_SECRET_KEY={fake_keys.STRIPE_SECRET}", "NODE_ENV=production"]
        return Reply("# Production settings\n" + "\n".join(lines) + "\n", "text/plain")
    if path == "/.git/HEAD":
        return Reply("ref: refs/heads/main\n", "text/plain")
    if path == "/backup.sql":
        return Reply("-- PostgreSQL database dump\nCREATE TABLE notes (id integer, body text);\n", "application/sql")

    return Reply(_page("Not found", "<p>There is nothing here.</p>"), status=404)


# --------------------------------------------------------------------------------------------
# The fixed version
# --------------------------------------------------------------------------------------------

SECURITY_HEADERS = [
    ("Content-Security-Policy", "default-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"),
    ("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "strict-origin-when-cross-origin"),
]


def fixed_app(https_origin: str) -> App:
    def app(request: Request) -> Reply:
        # FIX: plain HTTP does nothing except send people to HTTPS.
        if not request.secure:
            return Reply(status=308, headers=[("Location", https_origin + request.path)])
        reply = _fixed_route(request, https_origin)
        reply.headers += SECURITY_HEADERS  # FIX: on every answer, not just the home page
        return reply

    return app


def _fixed_route(request: Request, own_origin: str) -> Reply:
    path = request.path
    home = _page("Quick Notes", '<p>A tiny notes app, built with care.</p><ul id="notes"></ul>')

    if path == "/":
        # FIX: the login cookie can't be read by scripts, sent over HTTP, or sent by other sites.
        return Reply(
            home,
            headers=[("Set-Cookie", "session_id=demo-session-value; Path=/; Secure; HttpOnly; SameSite=Lax"), ("Set-Cookie", "theme=light; Path=/; Secure; SameSite=Lax")],
        )
    if path == "/about":
        return Reply(_page("About Quick Notes", "<p>Made for testing WAPT.</p>"))
    if path == "/login":
        return Reply(_page("Log in", LOGIN_FORM))

    if path in ("/api/notes", "/api/status"):
        # FIX: only this app's own address is allowed, compared exactly.
        origin = request.headers.get("Origin")
        cors = [("Access-Control-Allow-Origin", own_origin), ("Access-Control-Allow-Credentials", "true")] if origin == own_origin else []
        data = NOTES if path == "/api/notes" else {"status": "ok"}
        return Reply(json.dumps(data), "application/json", headers=[*cors, ("Vary", "Origin")])

    if path == "/assets/app.js":
        # FIX: only a key that is meant to be public. The secret ones stay on the server.
        script = f'const config = {{ stripePublic: "{fake_keys.STRIPE_PUBLISHABLE}", supabaseAnon: "{fake_keys.SUPABASE_ANON}" }};\n'
        return Reply(script + 'globalThis.appStatus = () => fetch("/api/status");\n' + SHOW_NOTES, "text/javascript")
    if path == "/app.css":
        return Reply(CSS, "text/css")

    # Like many single-page apps, this one answers every unknown address with the home page and
    # status 200. So /.env "exists" here, and a scanner that trusts status codes would be fooled.
    return Reply(home)
