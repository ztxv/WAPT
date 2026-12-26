"""A tiny local web server whose answers each test decides, plus scan shortcuts."""

from __future__ import annotations

import socket
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from wapt.client import SafeClient
from wapt.engine import Settings, run_scan
from wapt.scope import load_scope
from wapt.urls import parse_url

HTML = [("Content-Type", "text/html; charset=utf-8")]
JS = [("Content-Type", "text/javascript")]


class Recorder:
    def __init__(self, port: int):
        self.port = port
        self.url = f"http://localhost:{port}"
        self.requests: list[tuple[str, str, dict[str, str]]] = []

    @property
    def paths(self) -> list[str]:
        return [path for _, path, _ in self.requests]


@contextmanager
def serve(routes):
    """`routes` maps a path to (status, headers, body), or to a function(headers) returning that."""

    class Handler(BaseHTTPRequestHandler):
        def answer(self):
            recorder.requests.append((self.command, self.path, dict(self.headers)))
            reply = routes.get(self.path, (404, HTML, "not here"))
            status, headers, body = reply(self.headers) if callable(reply) else reply
            body = body.encode() if isinstance(body, str) else body
            self.send_response(status)
            for name, value in headers:
                self.send_header(name, value)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            try:
                if self.command != "HEAD":
                    self.wfile.write(body)
            except OSError:
                pass  # the scanner stopped reading early, which it's allowed to do

        do_GET = do_HEAD = do_OPTIONS = do_POST = answer

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    recorder = Recorder(server.server_port)
    threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True).start()
    try:
        yield recorder
    finally:
        server.shutdown()
        server.server_close()


def write_scope(folder: Path, *hosts: str, extra: str = "") -> Path:
    path = folder / "scope.toml"
    path.write_text("".join(f'[[sites]]\nhost = "{h}"\n' for h in hosts or ["localhost"]) + extra, "utf-8")
    return path


def settings_for(folder: Path, *hosts: str, extra: str = "") -> Settings:
    return Settings(write_scope(folder, *hosts, extra=extra), folder / "scans", folder / "tokens.json")


FAST = {"sleep": lambda seconds: None}


def scan(folder: Path, address: str, **options) -> dict:
    options.setdefault("client_options", FAST)
    return run_scan(address, settings_for(folder), **options).result


def pretend_remote(port: int, address: str = "93.184.215.14") -> dict:
    """Client options that make any host name look public while really reaching a local server."""
    return {
        "resolve": lambda host, _port: [address],
        "connect": lambda _address, _port, timeout: socket.create_connection(("127.0.0.1", port), timeout),
        "sleep": lambda seconds: None,
    }


def client_for(folder: Path, address: str, *hosts: str, extra: str = "", **options) -> SafeClient:
    scope = load_scope(write_scope(folder, *hosts, extra=extra))
    options = {"sleep": lambda seconds: None, "token_file": folder / "tokens.json", **options}
    return SafeClient(scope, parse_url(address), **options)


def rule_ids(result: dict) -> set[str]:
    return {finding["rule_id"] for finding in result["findings"]}


def check(result: dict, check_id: str) -> dict:
    return next(c for c in result["checks"] if c["id"] == check_id)
