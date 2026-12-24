"""The API and the pages it serves. Listens on 127.0.0.1 only."""

from __future__ import annotations

import mimetypes
import os
import socket
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Annotated

import uvicorn
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, StringConstraints

from wapt import __version__, storage
from wapt.api.guard import PAGE_POLICY, Guard
from wapt.api.jobs import BusyError, Jobs
from wapt.api.plain import render_plain
from wapt.compare import compare_saved
from wapt.engine import Settings
from wapt.errors import ScopeError, WaptError
from wapt.scope import load_scope
from wapt.urls import is_local_host

ADDRESS = "127.0.0.1"  # this computer only; there is deliberately no option to change it
DEFAULT_PORT = 8787
WEB_DIR = Path(__file__).parent.parent / "web"

# Windows can have the wrong type for .js in its registry, and browsers then refuse the file.
for kind, ending in (("text/javascript", ".js"), ("text/css", ".css"), ("image/svg+xml", ".svg"), ("font/woff2", ".woff2")):
    mimetypes.add_type(kind, ending)


class ScanRequest(BaseModel):
    address: Annotated[str, StringConstraints(min_length=1, max_length=2000)]


def create_app(settings: Settings, port: int = DEFAULT_PORT, web_dir: Path = WEB_DIR) -> Guard:
    # The automatic API documentation is off, because it loads scripts from another site.
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    jobs = Jobs(settings)
    guard = Guard(app, port)
    app.state.jobs = jobs
    index = web_dir / "index.html"
    page_headers = {"Content-Security-Policy": PAGE_POLICY}

    @app.exception_handler(WaptError)
    async def explain(request: Request, error: WaptError) -> JSONResponse:
        status = 409 if isinstance(error, BusyError) else 403 if isinstance(error, ScopeError) else 400
        return JSONResponse({"detail": str(error)}, status)

    @app.get("/api/session")
    def session() -> dict:
        return {
            "token": guard.token,
            "version": __version__,
            "reports_folder": str(settings.scans_dir.resolve()),
        }

    @app.get("/api/scope")
    def scope() -> dict:
        """Read-only on purpose: the scope file can only be changed by hand."""
        loaded = load_scope(settings.scope_file)
        return {
            "file": str(loaded.path.resolve()),
            "sites": [
                {"host": s.host, "name": s.name, "url": s.url, "local": is_local_host(s.host)} for s in loaded.sites
            ],
        }

    @app.get("/api/scans")
    def scans() -> dict:
        return {"scans": storage.list_scans(settings.scans_dir), "running": jobs.current()}

    @app.post("/api/scans", status_code=202)
    def start(body: ScanRequest) -> dict:
        return jobs.start(body.address)

    @app.get("/api/scans/{scan_id}/progress")
    def progress(scan_id: str) -> dict:
        job = jobs.get(scan_id)
        if job is None:  # from before the dashboard was started, or not a scan at all
            job = {"id": scan_id, "target": result(scan_id)["scan"]["target"], "state": "finished"}
            job |= {"step": 1, "total": 1, "message": "Done"}
        return job

    @app.get("/api/scans/{scan_id}")
    def result(scan_id: str) -> dict:
        try:
            return storage.load_scan(settings.scans_dir, scan_id)
        except WaptError as error:
            raise HTTPException(404, str(error)) from None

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

    @app.get("/reports/{scan_id}")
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
        app.mount("/assets", StaticFiles(directory=web_dir / "assets"))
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
            "To use another port, add --port 8788."
        ) from None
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
