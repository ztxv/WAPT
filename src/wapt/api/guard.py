"""Keeps other websites, open in the same browser, away from this API.

The API listens on this computer only, but any web page can still try to send requests to
127.0.0.1. Three things stop that:
  - Host must be this server's own address, which defeats DNS rebinding (a website that
    changes its own name to point at 127.0.0.1).
  - Origin, when a browser sends it, must be this server's own address. Browsers also label
    where a request came from in Sec-Fetch-Site, and API calls from other sites are refused.
  - Anything that changes something (starting a scan, adding a site, deleting) also needs the
    session token, which other websites can't read.
"""

from __future__ import annotations

import hmac
import json
import secrets

# Sent with every answer. WAPT found these missing when it first scanned its own dashboard.
SECURITY_HEADERS = {
    "content-security-policy": (
        "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self'; "
        "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    ),
    "x-content-type-options": "nosniff",
    "referrer-policy": "same-origin",
    "cross-origin-resource-policy": "same-origin",
}
# For /plain and the reports, which have their styles and font inside the page and no scripts at all.
# Each page also carries a stricter policy of its own that names its exact styles.
PAGE_POLICY = (
    "default-src 'none'; style-src 'unsafe-inline'; font-src data:; base-uri 'none'; form-action 'none'; "
    "frame-ancestors 'none'"
)
TOKEN_HEADER = "x-wapt-token"
SAFE_METHODS = frozenset({"GET", "HEAD"})


class Guard:
    def __init__(self, app, port: int):
        self.app = app
        self.hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}
        self.origins = {f"http://{host}" for host in self.hosts}
        self.token = secrets.token_urlsafe(32)

    def refusal(self, method: str, path: str, headers: dict[str, list[str]]) -> str | None:
        """Return why a request is refused, or None if it may go ahead."""

        def one(name: str) -> str | None:
            values = headers.get(name, [])
            return values[0] if len(values) == 1 else None if not values else "(sent twice)"

        if (one("host") or "").lower() not in self.hosts:
            return "This address isn't allowed. Open the dashboard at the address WAPT printed when it started."
        origin = one("origin")
        if origin is not None and origin not in self.origins:
            return "Requests from other websites aren't allowed."
        if path.startswith("/api/") and one("sec-fetch-site") not in (None, "same-origin", "none"):
            return "Requests from other websites aren't allowed."
        if method not in SAFE_METHODS and not hmac.compare_digest(
            (one(TOKEN_HEADER) or "").encode(), self.token.encode()
        ):
            return "The session token is missing or out of date. Reload the dashboard."
        return None

    async def __call__(self, scope, receive, send):
        if scope["type"] == "lifespan":
            return await self.app(scope, receive, send)
        if scope["type"] != "http":
            return None

        async def send_with_headers(message):
            if message["type"] == "http.response.start":
                sent = {name.decode("latin-1").lower() for name, _ in message["headers"]}
                extra = dict(SECURITY_HEADERS)
                # Without this, browsers guess how long a page stays good, and show the old dashboard after an update.
                extra["cache-control"] = "no-store" if scope["path"].startswith("/api/") else "no-cache"
                message["headers"] = [
                    *message["headers"],
                    *((name.encode(), value.encode()) for name, value in extra.items() if name not in sent),
                ]
            await send(message)

        headers: dict[str, list[str]] = {}
        for name, value in scope["headers"]:
            headers.setdefault(name.decode("latin-1").lower(), []).append(value.decode("latin-1"))
        reason = self.refusal(scope["method"], scope["path"], headers)
        if reason is None:
            return await self.app(scope, receive, send_with_headers)
        body = json.dumps({"detail": reason}).encode()
        await send_with_headers(
            {
                "type": "http.response.start",
                "status": 403,
                "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())],
            }
        )
        await send({"type": "http.response.body", "body": body})
