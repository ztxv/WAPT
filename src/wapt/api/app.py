"""The API and the pages it serves. Listens on 127.0.0.1 only."""

from __future__ import annotations

import mimetypes
import os
import re
import socket
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import asdict
from pathlib import Path
from typing import Annotated
from urllib.parse import quote

import uvicorn
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, StringConstraints

from wapt import __version__, ownership, storage
from wapt.api.guard import PAGE_POLICY, Guard
from wapt.api.jobs import Jobs
from wapt.checks import all_checks
from wapt.commands import command
from wapt.compare import compare_saved
from wapt.engine import Settings
from wapt.errors import BusyError, NothingToCompareError, NotInScopeError, OwnershipError, ScopeError, WaptError
from wapt.kinds import DEFAULT_KIND, KINDS, describe, limits_for
from wapt.pages import render_plain
from wapt.preferences import FASTEST, SLOWEST, Preferences, load_preferences, save_preferences
from wapt.report import file_name, render_report, site_of
from wapt.scope import Site, add_site, load_scope, remove_site
from wapt.urls import guess_url, normalise_host

ADDRESS = "127.0.0.1"  # this computer only; there is deliberately no option to change it
DEFAULT_PORT = 8787
WEB_DIR = Path(__file__).parent.parent / "web"

# Windows can have the wrong type for .js in its registry, and browsers then refuse the file.
for kind, ending in (("text/javascript", ".js"), ("text/css", ".css"), ("image/svg+xml", ".svg"), ("font/woff2", ".woff2")):
    mimetypes.add_type(kind, ending)


# Vite puts a code in a file's name that changes with its content, such as index-Bw0rlGOe.js.
NAMED_BY_CONTENT = re.compile(r"-[\w-]{8}\.(?:js|css|svg|woff2)$")

UNDO_SECONDS = 10

Address = Annotated[str, StringConstraints(min_length=1, max_length=2000)]


class ScanRequest(BaseModel):
    address: Address
    kind: Annotated[str, StringConstraints(max_length=20)] = DEFAULT_KIND


class SiteRequest(BaseModel):
    address: Address


class SettingsRequest(BaseModel):
    usual_scan: str | None = None
    requests_per_second: int | None = None
    checks: dict[str, bool] | None = None  # only the ones to change
    skip_pages: list[str] | None = None
    outside_lookups: bool | None = None


class Assets(StaticFiles):
    """The dashboard's files. guard.py tells browsers to ask again for every file that doesn't say otherwise."""

    def file_response(self, full_path, *args, **kwargs):
        response = super().file_response(full_path, *args, **kwargs)
        if NAMED_BY_CONTENT.search(os.path.basename(full_path)):
            response.headers["Cache-Control"] = "public, max-age=31536000, immutable"
        return response


def _refusal(error: WaptError) -> tuple[int, str]:
    """The status, and a word the dashboard uses to say what to do next."""
    if isinstance(error, BusyError):
        return 409, "busy"
    if isinstance(error, NotInScopeError):
        return 403, "not_in_scope"
    if isinstance(error, OwnershipError):
        return 403, "not_proven"
    return (403, "not_allowed") if isinstance(error, ScopeError) else (400, "other")


def create_app(settings: Settings, port: int = DEFAULT_PORT, web_dir: Path = WEB_DIR) -> Guard:
    # The automatic API documentation is off, because it loads scripts from another site.
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    jobs = Jobs(settings)
    guard = Guard(app, port)
    app.state.jobs = jobs
    writing = threading.Lock()  # one change to the scope file or the scans folder at a time
    timers: dict[str, threading.Timer] = {}  # deleted scans that can still be brought back
    index = web_dir / "index.html"
    page_headers = {"Content-Security-Policy": PAGE_POLICY}

    @app.exception_handler(WaptError)
    async def explain(request: Request, error: WaptError) -> JSONResponse:
        status, reason = _refusal(error)
        return JSONResponse({"detail": str(error), "reason": reason}, status)

    def listed(host: str) -> Site:
        host = normalise_host(host)
        site = next((site for site in load_scope(settings.scope_file).sites if site.host == host), None)
        if site is None:
            raise HTTPException(404, f"{host} isn't in the scope file.")
        return site

    @app.get("/api/session")
    def session() -> dict:
        return {
            "token": guard.token,
            "version": __version__,
            "reports_folder": str(settings.scans_dir.resolve()),
            "commands": {
                "serve": command("serve"), "demo": command("demo --serve"), "source": command("source path/to/project"),
            },
        }  # fmt: skip

    # -- settings --------------------------------------------------------------------------

    @app.get("/api/settings")
    def read_settings() -> dict:
        scope, chosen = load_scope(settings.scope_file), load_preferences(settings.preferences_file)
        speed = limits_for(KINDS[DEFAULT_KIND], scope, chosen.requests_per_second).requests_per_second
        return {
            "usual_scan": chosen.usual_scan,
            "requests_per_second": chosen.requests_per_second or max(SLOWEST, round(speed)),
            "slowest": SLOWEST,
            "fastest": FASTEST,
            "scope_file": str(scope.path.resolve()),
            "scope_speed": scope.own_limits.get("requests_per_second"),
            "kinds": [describe(kind, scope) for kind in KINDS.values()],
            "checks": [
                {"id": c.id, "title": c.title, "text": c.text, "on": chosen.checks.get(c.id, not c.opt_in)} for c in all_checks()
            ],
            "skip_pages": list(chosen.skip_pages),
            "outside_lookups": chosen.outside_lookups,
        }

    @app.put("/api/settings")
    def change_settings(body: SettingsRequest) -> dict:
        with writing:
            before = load_preferences(settings.preferences_file)
            changed = {name: value for name, value in body.model_dump().items() if value is not None}
            if "checks" in changed:
                if unknown := set(changed["checks"]) - {check.id for check in all_checks()}:
                    raise WaptError(f"There is no check called {sorted(unknown)[0]!r}.")
                changed["checks"] = {**before.checks, **changed["checks"]}
            save_preferences(settings.preferences_file, Preferences(**{**asdict(before), **changed}))
        return read_settings()

    # -- sites -----------------------------------------------------------------------------

    @app.get("/api/scope")
    def scope() -> dict:
        loaded = load_scope(settings.scope_file)
        proofs = ownership.load_proofs(settings.token_file)
        return {"file": str(loaded.path.resolve()), "sites": [ownership.site_entry(site, proofs) for site in loaded.sites]}

    @app.post("/api/sites", status_code=201)
    def add(body: SiteRequest) -> dict:
        """List a site that isn't proven yet, and say how to prove it. Nothing is sent to the site."""
        with writing:
            site = add_site(settings.scope_file, guess_url(body.address))
            return ownership.challenge(site, settings.token_file)

    @app.get("/api/sites/{host}/proof")
    def proof(host: str) -> dict:
        with writing:
            return ownership.challenge(listed(host), settings.token_file)

    @app.post("/api/sites/{host}/check")
    def check_site(host: str) -> dict:
        """Look for the token in DNS now, and remember the site if it's there."""
        proof = jobs.look_for_token(listed(host).host)
        return {"proven": True, "how": proof.how, "token": proof.token}

    @app.delete("/api/sites/{host}")
    def forget_site(host: str) -> dict:
        with writing:
            remove_site(settings.scope_file, normalise_host(host))
        return {"removed": True}

    # -- scans -----------------------------------------------------------------------------

    @app.get("/api/scans")
    def scans() -> dict:
        allowed = load_scope(settings.scope_file)

        def more(scan: dict) -> dict:
            try:
                again = scan["mode"] == "web" and allowed.allows(guess_url(scan["target"]).host)
            except ScopeError:  # a result file that somebody edited
                again = False
            return {"site": site_of(scan), "can_scan_again": again}

        items = storage.list_scans(settings.scans_dir)
        return {"scans": [{**item, **more(item["scan"])} for item in items], "running": jobs.current()}

    @app.post("/api/scans", status_code=202)
    def start(body: ScanRequest) -> dict:
        return jobs.start(body.address, body.kind)

    @app.delete("/api/scans/{scan_id}")
    def delete(scan_id: str) -> dict:
        """Take a scan away. It can be brought back for a few seconds, and is then removed for good."""
        with writing:
            _find(scan_id)
            storage.delete_scan(settings.scans_dir, scan_id)

        def for_good() -> None:
            with writing:
                if timers.pop(scan_id, None):  # not if it was brought back at the very last moment
                    storage.empty_bin(settings.scans_dir, scan_id)

        timer = threading.Timer(UNDO_SECONDS, for_good)
        timer.daemon = True
        timers[scan_id] = timer
        timer.start()
        return {"undo_seconds": UNDO_SECONDS}

    @app.post("/api/scans/{scan_id}/restore")
    def restore(scan_id: str) -> dict:
        with writing:
            if timer := timers.pop(scan_id, None):
                timer.cancel()
            storage.restore_scan(settings.scans_dir, scan_id)
        return {"restored": True}

    def _find(scan_id: str) -> dict:
        try:
            return storage.load_scan(settings.scans_dir, scan_id)
        except WaptError as error:
            raise HTTPException(404, str(error)) from None

    @app.get("/api/scans/{scan_id}/progress")
    def progress(scan_id: str) -> dict:
        job = jobs.get(scan_id)
        if job is None:  # from before the dashboard was started, or not a scan at all
            scan = _find(scan_id)["scan"]
            job = {"id": scan_id, "target": scan["target"], "site": site_of(scan), "kind": scan["kind"], "state": "finished"}
            job |= {"step": 1, "total": 1, "message": "Done", "reason": None, "checks": []}
        return job

    @app.get("/api/scans/{scan_id}")
    def result(scan_id: str) -> dict:
        return _find(scan_id)

    @app.post("/api/scans/{scan_id}/findings/{finding_id}/check")
    def check_again(scan_id: str, finding_id: str) -> dict:
        """Look at one problem again and say if it's fixed. The saved scan stays as it is."""
        result = _find(scan_id)
        if result["scan"]["mode"] != "web":
            raise WaptError("Source code can't be checked again from the dashboard.")
        return jobs.check_again(result, finding_id)

    @app.get("/api/scans/{scan_id}/report")
    def download(scan_id: str) -> HTMLResponse:
        """The report as a file to keep or send. It has no links to WAPT's other pages, because they won't be there."""
        result = _find(scan_id)
        name = quote(file_name(result["scan"]))
        return HTMLResponse(
            render_report(result, alone=True), headers={**page_headers, "Content-Disposition": f"attachment; filename*=UTF-8''{name}"}
        )

    @app.get("/api/scans/{scan_id}/changes")
    def changes(scan_id: str) -> dict:
        """What changed since the scan of this site before this one. If there's nothing to compare, `why` can say why."""
        if _find(scan_id)["scan"]["status"] == "failed":
            return {"comparison": None, "why": None}
        try:
            return {"comparison": compare_saved(settings.scans_dir, newer_id=scan_id), "why": None}
        except NothingToCompareError:
            return {"comparison": None, "why": None}
        except WaptError as error:
            return {"comparison": None, "why": str(error)}

    @app.get("/api/compare")
    def compare(older: str | None = None, newer: str | None = None) -> dict:
        """What changed between two scans. Without ids: the latest scan and the one before it of the same site."""
        try:
            for scan_id in filter(None, (older, newer)):
                storage.load_scan(settings.scans_dir, scan_id)
            if not (older and newer) and not storage.list_scans(settings.scans_dir):
                raise WaptError("No saved scans yet.")
        except WaptError as error:
            raise HTTPException(404, str(error)) from None
        return compare_saved(settings.scans_dir, older, newer)

    # Reports are the files from the scans folder. Their way back leads to this address, and there's only one list here.
    @app.get("/reports/index.html")
    def reports() -> RedirectResponse:
        return RedirectResponse("/plain")

    @app.get("/reports/{scan_id}")
    def report_folder(scan_id: str) -> RedirectResponse:
        _find(scan_id)
        return RedirectResponse(f"/reports/{scan_id}/report.html")

    @app.get("/reports/{scan_id}/report.html")
    def report(scan_id: str) -> FileResponse:
        try:
            path = storage.scan_folder(settings.scans_dir, scan_id) / "report.html"
        except WaptError as error:
            raise HTTPException(404, str(error)) from None
        if not path.is_file():
            raise HTTPException(404, "There is no saved report with that id.")
        return FileResponse(path, media_type="text/html; charset=utf-8", headers=page_headers)

    @app.get("/plain")
    def plain() -> HTMLResponse:
        folder = str(settings.scans_dir.resolve())
        return HTMLResponse(render_plain(storage.list_scans(settings.scans_dir), folder, not index.is_file()), headers=page_headers)

    @app.get("/")
    def home():
        return FileResponse(index) if index.is_file() else RedirectResponse("/plain")

    if (web_dir / "assets").is_dir():
        app.mount("/assets", Assets(directory=web_dir / "assets"))
    return guard


def make_server(
    settings: Settings, port: int = DEFAULT_PORT, web_dir: Path = WEB_DIR
) -> tuple[uvicorn.Server, socket.socket]:
    """Return a uvicorn server and its listening socket. Port 0 picks a free port."""
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    if os.name != "nt":  # on Windows this would let two programs share the port
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        listener.bind((ADDRESS, port))
    except OSError:
        listener.close()
        raise WaptError(
            f"Port {port} is already in use. WAPT may already be running at http://{ADDRESS}:{port}/. "
            f"To use another port: {command('serve --port 8788')}"
        ) from None
    storage.empty_bin(settings.scans_dir)  # left over if WAPT was closed right after a delete
    storage.update_index(settings.scans_dir)
    app = create_app(settings, listener.getsockname()[1], web_dir)
    config = uvicorn.Config(app, log_level="warning", access_log=False, server_header=False, lifespan="off", ws="none")
    return uvicorn.Server(config), listener


@contextmanager
def run_in_background(settings: Settings, port: int = 0) -> Iterator[int]:
    """Run the dashboard while the block runs. Gives the port it is using."""
    server, listener = make_server(settings, port)
    thread = threading.Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
    thread.start()
    try:
        while not server.started and thread.is_alive():
            time.sleep(0.02)
        if not server.started:
            raise WaptError("The dashboard could not be started.")
        yield listener.getsockname()[1]
    finally:
        server.should_exit = True
        thread.join(5)
        listener.close()
        storage.empty_bin(settings.scans_dir)
