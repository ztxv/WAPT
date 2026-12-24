"""Answers requests the way a recorded app did, so a scan needs no Node and gives the same result everywhere.

A recording maps "<kind> <path>" to an answer. Kinds: `page` (a plain visit), `origin` (a request from
another website), `preflight` (a browser asking that website's permission first) and `http` (a visit
without encryption). "/api/*" and "/*" say how the app answers addresses that weren't recorded.
"""

from __future__ import annotations

import base64

from wapt.benchmark.samples import fill_keys
from wapt.demo.apps import App, Reply, Request

ORIGIN, SELF = "{origin}", "{self}"  # stand for the visitor's Origin header and the app's own address


def _find(recording: dict, kind: str, path: str) -> dict | None:
    if f"page {path}" not in recording:
        path = "/api/*" if path == "/api" or path.startswith("/api/") else "/*"
    # The other kinds are only recorded when they differ from a plain visit.
    return recording.get(f"{kind} {path}") or recording.get(f"page {path}")


def replay_app(recording: dict, own_origin: str, hosting_redirects: bool) -> App:
    def app(request: Request) -> Reply:
        origin = request.headers.get("Origin")
        if not request.secure:
            if hosting_redirects:
                return Reply(status=308, headers=[("Location", own_origin + request.path)])
            kind = "http"
        elif request.method == "OPTIONS":
            kind = "preflight"
        else:
            kind = "origin" if origin else "page"
        answer = _find(recording, kind, request.path)
        if answer is None:
            return Reply("Not recorded", "text/plain", 404)

        def fill(text: str) -> str:
            return fill_keys(text).replace(ORIGIN, origin or "").replace(SELF, own_origin)

        headers = [(name, fill(value)) for name, value in answer["headers"]]
        kinds = [value for name, value in headers if name.lower() == "content-type"]
        body = base64.b64decode(answer["base64"]) if "base64" in answer else fill(answer["body"])
        rest = [(name, value) for name, value in headers if name.lower() != "content-type"]
        return Reply(body, kinds[0] if kinds else "", answer["status"], rest)

    return app
