"""Runs scans in the background, one at a time, and remembers how far along they are."""

from __future__ import annotations

import logging
import threading
from dataclasses import asdict, dataclass

from wapt.engine import Settings, run_scan
from wapt.errors import WaptError
from wapt.masking import clean
from wapt.scope import load_scope
from wapt.storage import new_scan_id
from wapt.urls import parse_url

log = logging.getLogger("wapt.api")

KEEP = 20


class BusyError(WaptError):
    """A scan is already running."""


@dataclass
class Job:
    id: str
    target: str
    state: str = "running"  # running, finished, refused or crashed
    step: int = 0
    total: int = 1
    message: str = "Starting"


class Jobs:
    def __init__(self, settings: Settings):
        self._settings = settings
        self._lock = threading.Lock()
        self._jobs: dict[str, Job] = {}
        self._thread: threading.Thread | None = None

    def start(self, address: str) -> dict:
        """Start a scan. An address outside the scope file is refused here, before any thread starts."""
        target = parse_url(address)
        load_scope(self._settings.scope_file).require(target)
        with self._lock:
            if any(job.state == "running" for job in self._jobs.values()):
                raise BusyError("A scan is already running. Wait for it to finish, then start the next one.")
            job = Job(new_scan_id(), target.display)
            self._jobs[job.id] = job
            while len(self._jobs) > KEEP:
                del self._jobs[next(iter(self._jobs))]
        self._thread = threading.Thread(target=self._run, args=(job, str(target)), daemon=True)
        self._thread.start()
        return asdict(job)

    def _run(self, job: Job, address: str) -> None:
        def progress(step: int, total: int, text: str) -> None:
            with self._lock:
                job.step, job.total, job.message = step, total, clean(text)

        try:
            run_scan(address, self._settings, scan_id=job.id, progress=progress)
            state, message = "finished", "Done"
        except WaptError as error:
            state, message = "refused", clean(str(error))
        except Exception:
            log.exception("A scan stopped unexpectedly")
            state, message = "crashed", "The scan stopped because of a fault in WAPT. The window it runs in has details."
        with self._lock:
            job.state, job.message = state, message

    def get(self, job_id: str) -> dict | None:
        with self._lock:
            job = self._jobs.get(job_id)
            return asdict(job) if job else None

    def current(self) -> dict | None:
        with self._lock:
            return next((asdict(job) for job in self._jobs.values() if job.state == "running"), None)

    def wait(self, timeout: float = 60) -> None:
        if self._thread:
            self._thread.join(timeout)
