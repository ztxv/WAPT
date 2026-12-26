"""Runs scans in the background, one at a time, and remembers how far along they are."""

from __future__ import annotations

import logging
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from copy import deepcopy
from dataclasses import asdict, dataclass, field

from wapt import authorization, ownership
from wapt.engine import Settings, check_again, check_ownership, checks_for, run_scan
from wapt.errors import BusyError, OwnershipError, WaptError
from wapt.kinds import DEFAULT_KIND
from wapt.masking import clean
from wapt.models import Outcome
from wapt.preferences import Preferences, load_preferences
from wapt.report import site_of, status_words
from wapt.rulebook import SEVERITIES
from wapt.storage import new_scan_id
from wapt.urls import guess_url

log = logging.getLogger("wapt.api")

KEEP = 20


@dataclass
class Job:
    id: str
    target: str
    site: str
    kind: str
    state: str = "running"  # running, finished, refused or crashed
    step: int = 0
    total: int = 1
    message: str = "Starting"
    reason: str | None = None  # not_proven, if the site was never verified
    checks: list[dict] = field(default_factory=list)  # each check, and its result as soon as it has one


def _result_of(check: str, title: str, outcome: Outcome) -> dict:
    severities = [finding.rule.severity for finding in outcome.findings]
    return {
        "status": outcome.status,
        "words": status_words(outcome.to_dict(check, title)),
        "by_severity": {name: severities.count(name) for name in SEVERITIES},
    }


class Jobs:
    def __init__(self, settings: Settings):
        self._settings = settings
        self._lock = threading.Lock()
        self._jobs: dict[str, Job] = {}
        self._thread: threading.Thread | None = None
        self._looking = False  # a token or one problem is being checked

    def _make_sure_nothing_runs(self) -> None:
        if self._looking or any(job.state == "running" for job in self._jobs.values()):
            raise BusyError("A scan is already running. Wait for it to finish, then start the next one.")

    def start(self, address: str, kind: str = DEFAULT_KIND) -> dict:
        """Start a scan. What isn't allowed is refused here, before any thread starts.

        The engine checks all of this again before it reads anything.
        """
        target = guess_url(address)
        preferences = load_preferences(self._settings.preferences_file)
        checks, _ = checks_for(kind, preferences)
        authorization.queue_job(target, self._settings.scope_file, self._settings.token_file).require()
        with self._lock:
            self._make_sure_nothing_runs()
            waiting = [{"id": c.id, "title": c.title, "state": "waiting", "result": None} for c in checks]
            job = Job(new_scan_id(), target.display, site_of({"mode": "web", "target": target.display}), kind, checks=waiting)
            self._jobs[job.id] = job
            while len(self._jobs) > KEEP:
                del self._jobs[next(iter(self._jobs))]
        self._thread = threading.Thread(target=self._run, args=(job, str(target), preferences), daemon=True)
        self._thread.start()
        return self.get(job.id) or {}

    def _run(self, job: Job, address: str, preferences: Preferences) -> None:
        def progress(step: int, total: int, text: str) -> None:
            with self._lock:
                job.step, job.total, job.message = step, total, clean(text)

        def on_check(check_id: str, outcome: Outcome | None) -> None:
            with self._lock:
                entry = next(check for check in job.checks if check["id"] == check_id)
                entry["state"] = "checking" if outcome is None else "done"
                entry["result"] = _result_of(check_id, entry["title"], outcome) if outcome else None

        try:
            # The same choices as the list of checks above, even if somebody changes the settings right now.
            run_scan(
                address, self._settings, kind=job.kind, preferences=preferences, scan_id=job.id, progress=progress, on_check=on_check
            )
            state, message = "finished", "Done"
        except WaptError as error:
            if isinstance(error, OwnershipError):
                job.reason = "not_proven"
            state, message = "refused", clean(str(error), limit=2000)
        except Exception:
            log.exception("A scan stopped unexpectedly")
            state, message = "crashed", "The scan stopped because of a fault in WAPT. The window it runs in has details."
        with self._lock:
            job.state, job.message = state, message

    @contextmanager
    def _alone(self) -> Iterator[None]:
        """Do something short that contacts a site. Never at the same time as a scan or another one of these."""
        with self._lock:
            self._make_sure_nothing_runs()
            self._looking = True
        try:
            yield
        finally:
            with self._lock:
                self._looking = False

    def look_for_token(self, host: str) -> ownership.VerifiedToken:
        """Check whether a site publishes its token."""
        with self._alone():
            return check_ownership(host, self._settings)

    def check_again(self, result: dict, finding_id: str) -> dict:
        """Look at one problem from a saved scan again. The same rules as for a scan decide if that's allowed."""
        target = guess_url(result["scan"]["target"])
        authorization.queue_job(target, self._settings.scope_file, self._settings.token_file).require()
        with self._alone():
            return check_again(result, finding_id, self._settings)

    def get(self, job_id: str) -> dict | None:
        with self._lock:
            job = self._jobs.get(job_id)
            return deepcopy(asdict(job)) if job else None

    def current(self) -> dict | None:
        with self._lock:
            return next((asdict(job) for job in self._jobs.values() if job.state == "running"), None)

    def wait(self, timeout: float = 60) -> None:
        if self._thread:
            self._thread.join(timeout)
