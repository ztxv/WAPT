"""Runs the benchmark's sample apps for real and saves what they send.

    python tools/record_benchmark.py                      everything
    python tools/record_benchmark.py nextjs               one app
    python tools/record_benchmark.py nextjs can-be-framed one flaw ("clean" for the clean app)

You only need this after changing a sample app. It needs Node 22+, uv and internet access, because
it installs the apps' packages. Everything runs in a temporary folder, on this computer only.
"""

from __future__ import annotations

import base64
import http.client
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import urljoin, urlsplit

from wapt.benchmark.samples import Flaw, Sample, load_samples
from wapt.benchmark.replay import ORIGIN, SELF
from wapt.checks.exposed_files import FILES
from wapt.demo import fake_keys

STRANGER = "https://some-other-site.example"
KEYS = ("OPENAI", "SUPABASE_SERVICE")
IGNORED_HEADERS = frozenset("date connection keep-alive transfer-encoding content-length etag last-modified accept-ranges".split())
MAP_START = 70_000  # characters kept of a source map: a little more than WAPT itself reads

APPS = {
    "react-express": {
        "install": ["npm", "install", "--no-audit", "--no-fund"],
        "also": {"cors-any-origin": ["npm", "install", "--no-audit", "--no-fund", "--include=dev"]},
        "build": ["npx", "vite", "build"],
        "start": ["node", "server/index.js"],
        "env": {"NODE_ENV": "production"},
        "pages": ["/"],
        "api": ["/api", "/api/account/me", "/api/account/login", "/api/account/register", "/api/events", "/api/events/1"],
        "files": ["/potluck.db"],
    },
    "nextjs": {
        "install": ["npm", "install", "--no-audit", "--no-fund"],
        "build": ["npx", "next", "build"],
        "start": ["npx", "next", "start", "-p", "{port}"],
        "env": {
            "NEXT_TELEMETRY_DISABLED": "1",
            "NEXT_PUBLIC_SUPABASE_URL": "https://field-notes.supabase.example",
            "NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY": "publishable-key-goes-here",
            "SUPABASE_SECRET_KEY": "not-a-real-key",
        },
        "pages": ["/", "/login", "/notes", "/robots.txt"],
        "api": ["/api", "/api/notes", "/api/notes/1", "/api/export", "/api/widget"],
        "files": [],
    },
    "fastapi": {
        "install": ["uv", "venv", "-q", ".venv"],
        "also": {"": ["uv", "pip", "install", "-q", "--python", ".venv", "-r", "requirements.txt"]},
        "start": [".venv/bin/uvicorn", "app.main:app", "--port", "{port}"],
        "env": {"SESSION_SECRET": "made-up-for-the-recording"},
        "pages": ["/", "/login"],
        "api": ["/api", "/api/account/me", "/api/account/login", "/api/items", "/api/loans", "/api/loans/1"],
        "files": ["/static/backup.sql"],
    },
}


class Recorder:
    def __init__(self, port: int):
        self.port = port
        self.answers: dict[str, dict] = {}

    def ask(self, method: str, path: str, headers: dict[str, str]) -> dict:
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=20)
        connection.request(method, path, headers={"Host": f"localhost:{self.port}", "Accept": "*/*", **headers})
        reply = connection.getresponse()
        body = reply.read()
        kept = [[name, self._clean(value)] for name, value in reply.getheaders() if name.lower() not in IGNORED_HEADERS]
        answer: dict = {"status": reply.status, "headers": [[n, _hide_cookie(v) if n.lower() == "set-cookie" else v] for n, v in kept]}
        connection.close()
        try:
            text = self._clean(body.decode("utf-8"))
            answer["body"] = text[:MAP_START] if path.endswith(".map") else text
        except UnicodeDecodeError:
            answer["base64"] = base64.b64encode(body[:1_000]).decode()
        return answer

    def _clean(self, text: str) -> str:
        """Take out what changes on every run, and anything shaped like a key."""
        for name in KEYS:
            text = text.replace(getattr(fake_keys, name), "{{" + name + "}}")
        text = re.sub(rf"https?://localhost:{self.port}", SELF, text).replace(STRANGER, ORIGIN)
        nonce = re.search(r"'nonce-([^']+)'", text) or re.search(r'nonce="([^"]+)"', text)
        if nonce:
            text = text.replace(nonce.group(1), "cmVjb3JkZWQtbm9uY2U=")
        return re.sub(r'data-csrf="[^"]*"', 'data-csrf="recorded-token"', text)

    def record(self, path: str, save_as: str | None = None) -> dict:
        path_name = save_as or path
        secure = {"X-Forwarded-Proto": "https"}
        page = self.ask("GET", path, secure)
        self.answers[f"page {path_name}"] = page
        others = {
            "origin": self.ask("GET", path, {**secure, "Origin": STRANGER}),
            "preflight": self.ask("OPTIONS", path, {**secure, "Origin": STRANGER, "Access-Control-Request-Method": "GET"}),
        }
        for kind, answer in others.items():
            if answer != page:
                self.answers[f"{kind} {path_name}"] = answer
        return page

    def record_scripts(self, pages: list[tuple[str, str]]) -> None:
        queue = [urljoin(path, name) for path, html in pages for name in re.findall(r'(?:src|href)="([^"]+\.(?:js|css))"', html)]
        # Next.js names later scripts inside the page itself.
        queue += ["/_next/" + name for _, html in pages for name in re.findall(r"static/chunks/[\w.~-]+\.js", html)]
        while queue:
            path = urlsplit(queue.pop(0)).path
            if f"page {path}" in self.answers:
                continue
            text = self.record(path).get("body", "")
            if path.endswith(".js"):
                queue += [urljoin(path, name) for name in re.findall(r"""["'`]((?:\.{0,2}/)[\w./-]+\.js)["'`]""", text)]
                self.record(path + ".map")
                if named := re.search(r"sourceMappingURL=(\S+\.map)", text):
                    self.record(urljoin(path, named.group(1)))


def _hide_cookie(value: str) -> str:
    return re.sub(r"^([^=;]+)=[^;]+", r"\1=recorded-value", value)


def _run(command: list[str], folder: Path, env: dict[str, str]) -> None:
    done = subprocess.run(command, cwd=folder, env=env, capture_output=True, text=True)
    if done.returncode:
        raise SystemExit(f"{' '.join(command)} failed in {folder}:\n{done.stdout[-3000:]}\n{done.stderr[-3000:]}")


def record(sample: Sample, flaw: Flaw | None, installed: Path, port: int) -> dict[str, dict]:
    plan = APPS[sample.name]
    env = {**os.environ, **plan["env"], "PORT": str(port)}
    with tempfile.TemporaryDirectory(prefix="wapt-record-") as temporary:
        folder = Path(temporary) / sample.name
        shutil.copytree(installed, folder, symlinks=True)
        sample.copy_to(folder, flaw)
        if flaw and flaw.id in plan.get("also", {}):
            _run(plan["also"][flaw.id], folder, env)
        if "build" in plan:
            _run(plan["build"], folder, env)
        command = [part.format(port=port) for part in plan["start"]]
        if command[0].startswith(".venv"):
            command = [str(folder / ".venv/bin/python"), "-m", "uvicorn", *command[1:]]
        with open(folder / "server.log", "w") as log:
            server = subprocess.Popen(command, cwd=folder, env=env, stdout=log, stderr=log, start_new_session=True)
        try:
            recorder = Recorder(port)
            for _ in range(100):
                try:
                    recorder.ask("GET", "/", {"X-Forwarded-Proto": "https"})
                    break
                except OSError:
                    time.sleep(0.1)
            pages = [(path, recorder.record(path).get("body", "")) for path in plan["pages"]]
            recorder.record_scripts(pages)
            for path in list(recorder.answers):  # scripts and maps: only the plain visit matters
                kind, name = path.split(" ", 1)
                if kind != "page" and name.endswith((".js", ".css", ".map")):
                    del recorder.answers[path]
            for path in [*plan["api"], *plan["files"], *(path for path, _, _ in FILES)]:
                recorder.record(path)
            recorder.record("/api/not-a-real-address", "/api/*")
            recorder.record("/not-a-real-address", "/*")
            if not sample.hosting_redirects:
                recorder.answers["http /"] = recorder.ask("GET", "/", {})
            return recorder.answers
        finally:
            os.killpg(server.pid, 15)
            server.wait()


def main() -> None:
    wanted_app, wanted_flaw = (sys.argv[1:] + [None, None])[:2]
    for number, sample in enumerate(load_samples()):
        if sample.name not in APPS or (wanted_app and sample.name != wanted_app):
            continue
        plan = APPS[sample.name]
        target = sample.folder / "recordings"
        target.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="wapt-install-") as temporary:
            installed = Path(temporary) / "app"
            sample.copy_to(installed)
            _run(plan["install"], installed, dict(os.environ))
            if "" in plan.get("also", {}):
                _run(plan["also"][""], installed, dict(os.environ))
            port = 9500 + number * 10
            if wanted_flaw in (None, "clean"):
                clean = record(sample, None, installed, port)
                _save(target / "clean.json", clean)
            clean = json.loads((target / "clean.json").read_text("utf-8"))
            for flaw in sample.flaws:
                if flaw.live and wanted_flaw in (None, flaw.id):
                    answers = record(sample, flaw, installed, port)
                    changed = {key: _shorten(value, clean.get(key)) for key, value in answers.items() if clean.get(key) != value}
                    gone = sorted(set(clean) - set(answers))
                    _save(target / f"{flaw.id}.json", {"gone": gone, "answers": changed})
                    print(f"{sample.name}/{flaw.id}: {len(changed)} answers differ", flush=True)


def _shorten(answer: dict, clean: dict | None) -> dict:
    """Most flaws only change headers, so don't store the same page again."""
    if clean and "body" in answer and clean.get("body") == answer["body"]:
        return {**{key: value for key, value in answer.items() if key != "body"}, "body_as_clean": True}
    return answer


def _save(path: Path, data: dict) -> None:
    path.write_text(json.dumps(data, indent=1, ensure_ascii=False, sort_keys=True) + "\n", "utf-8", newline="\n")


if __name__ == "__main__":
    main()
