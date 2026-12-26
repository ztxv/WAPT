"""Runs a scan from start to finish. The command line and the API both call `run_scan`."""

from __future__ import annotations

import logging
from collections.abc import Callable
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path

from wapt import __version__, ownership, siteinfo, storage
from wapt.checks import Check, Context, all_checks
from wapt.client import SafeClient
from wapt.compare import compare
from wapt.errors import FetchError, RequestLimitError, ScopeError, WaptError
from wapt.kinds import DEFAULT_KIND, get_kind, limits_for
from wapt.masking import clean
from wapt.models import Outcome, build_result
from wapt.preferences import Preferences, load_preferences
from wapt.rulebook import load_rules
from wapt.scope import DEFAULT_SCOPE_FILE, load_scope
from wapt.site import SiteContent, collect
from wapt.urls import parse_url

log = logging.getLogger("wapt.engine")

Progress = Callable[[int, int, str], None]
# Called with a check's id when it starts (and None), and again with its outcome when it's done.
CheckWatcher = Callable[[str, Outcome | None], None]


@dataclass(frozen=True)
class Settings:
    """Where WAPT keeps its files."""

    scope_file: Path = DEFAULT_SCOPE_FILE
    scans_dir: Path = storage.DEFAULT_SCANS_DIR
    token_file: Path = ownership.DEFAULT_TOKEN_FILE

    @property
    def preferences_file(self) -> Path:
        return self.token_file.with_name("settings.json")


@dataclass(frozen=True)
class FinishedScan:
    result: dict
    folder: Path

    @property
    def report(self) -> Path:
        return self.folder / "report.html"


def checks_for(kind: str, preferences: Preferences) -> tuple[tuple[Check, ...], tuple[Check, ...]]:
    """The checks that a kind of scan runs, in order, and the ones it leaves out because somebody turned them off."""
    wanted = get_kind(kind).checks
    usual = [check for check in all_checks() if wanted is None or check.id in wanted]
    running = tuple(check for check in usual if preferences.checks.get(check.id, not check.opt_in))
    if usual and not running:
        raise WaptError(f"Every check in a {kind} scan is turned off. Turn one on in Settings first.")
    return running, tuple(check for check in usual if check not in running and not check.opt_in)


def run_scan(
    address: str,
    settings: Settings = Settings(),
    *,
    kind: str = DEFAULT_KIND,
    preferences: Preferences | None = None,
    scan_id: str | None = None,
    http_port: int | None = None,
    local_ca_file: Path | None = None,
    progress: Progress = lambda step, total, text: None,
    on_check: CheckWatcher = lambda check_id, outcome: None,
    client_options: dict | None = None,
    lookups: siteinfo.Lookups = siteinfo.Lookups(),
    save: bool = True,
) -> FinishedScan:
    """Scan one site and save the result.

    Raises ScopeError or OwnershipError if the target isn't allowed; nothing is saved then.
    A target that is allowed but can't be reached gives a saved result with status "failed".

    kind: light, standard or deep. It decides how much to look at, within the scope file's limits.
    preferences: what was chosen in Settings. Read from the settings file if left out.
    http_port: which port should answer plain HTTP, when the HTTPS port isn't 443.
    local_ca_file: an extra certificate to trust, used only for hosts on this computer.
    save: False only gives the result back, as if the scan had never been made.
    """
    target = parse_url(address)
    scope = load_scope(settings.scope_file)
    depth = get_kind(kind)
    preferences = preferences or load_preferences(settings.preferences_file)
    checks, turned_off = checks_for(kind, preferences)
    scope = replace(scope, limits=limits_for(depth, scope, preferences.requests_per_second))
    rules = load_rules()
    client = SafeClient(
        scope,
        target,
        token_file=settings.token_file,
        http_port=http_port,
        local_ca_file=local_ca_file,
        skip_pages=preferences.skip_pages,
        **(client_options or {}),
    )
    total = len(checks) + 2
    started = datetime.now(UTC)
    outcomes: list[tuple[str, str, Outcome]] = []
    coverage: dict = {"pages": [], "scripts": [], "notes": []}
    failure: str | None = None
    info: siteinfo.SiteInfo | None = None

    progress(0, total, "Making sure this site is yours to scan")
    try:
        client.prove_ownership(target)
        progress(1, total, "Reading the site's pages and scripts")
        site = collect(client, lambda text: progress(1, total, text), scripts=any(check.reads_scripts for check in checks))
    except (FetchError, RequestLimitError) as error:
        failure = clean(str(error))
    except ScopeError as error:
        if client.requests_sent == 0:
            raise
        # The start page redirected somewhere we may not go.
        failure = clean(f"The start page redirects to an address WAPT may not visit. {error}")

    if failure:
        for check in checks:
            outcomes.append((check.id, check.title, Outcome(problems=[failure])))
    else:
        coverage = {
            "pages": sorted(clean(page.url.display) for page in site.pages),
            "scripts": sorted(clean(script.url.display) for script in site.scripts),
            "notes": site.page_gaps + site.script_gaps,
        }
        progress(1, total, "Looking up who hosts the site")
        info = _site_info(client, site, preferences, lookups)
        context = Context(client, site, rules, http_port, depth.more_files, depth.id, info.host if info else None, info is not None)
        for number, check in enumerate(checks, start=2):
            progress(number, total, f"Checking: {check.title}")
            on_check(check.id, None)
            outcome = _run_check(check, context)
            outcomes.append((check.id, check.title, outcome))
            on_check(check.id, outcome)

    incomplete = any(outcome.problems for _, _, outcome in outcomes)
    result = build_result(
        scan={
            "id": scan_id or storage.new_scan_id(),
            "mode": "web",
            "kind": depth.id,
            "target": target.display,
            "status": "failed" if failure else "incomplete" if incomplete else "complete",
            "error": failure,
            "turned_off": [check.title for check in turned_off],
            "started_at": started.isoformat(timespec="seconds"),
            "finished_at": datetime.now(UTC).isoformat(timespec="seconds"),
        },
        outcomes=outcomes,
        rules_version=rules.version,
        tool_version=__version__,
        coverage={**coverage, "requests_sent": client.requests_sent},
        site_info=info.data if info else None,
    )
    folder = storage.save_scan(settings.scans_dir, result) if save else settings.scans_dir
    progress(total, total, "Done")
    return FinishedScan(result, folder)


def check_again(older: dict, finding_id: str, settings: Settings, **options) -> dict:
    """Look at one problem from a saved scan again, and say if it's gone. Nothing is saved.

    `state` is fixed, still_there or unknown, and `why` explains an unknown. `also` names other problems that the same
    check found this time and not before, because a wrong fix can swap one problem for another.
    """
    finding = next((f for f in older["findings"] if f["id"] == finding_id), None)
    if finding is None or older["scan"]["mode"] != "web":
        raise WaptError("That problem isn't in this scan, or it can't be checked on its own.")
    chosen = load_preferences(settings.preferences_file)
    only = {check.id: check.id == finding["check"] for check in all_checks()}
    if not any(only.values()):
        raise WaptError("This version of WAPT doesn't have that check any more.")
    chosen = replace(chosen, checks=only, outside_lookups=False)
    scan = older["scan"]
    newer = run_scan(scan["target"], settings, kind=scan["kind"], preferences=chosen, save=False, **options).result
    comparison = compare(older, newer)

    # These two groups hold the older scan's own findings, so the id is exact. Anything else is still there, maybe with a new id.
    gone = {f["id"] for f in comparison["fixed"]}
    missed = {f["id"]: f["reason"] for f in comparison["not_checked"]}
    if finding_id in missed:
        return {"state": "unknown", "why": missed[finding_id], "also": []}
    also = [f["title"] for f in comparison["new"] if f["check"] == finding["check"]]
    return {"state": "fixed" if finding_id in gone else "still_there", "why": None, "also": also}


def check_ownership(host: str, settings: Settings, *, client_options: dict | None = None) -> ownership.VerifiedToken:
    """Return only proof observed during this check, never a saved display record."""
    scope = load_scope(settings.scope_file)
    site = next((site for site in scope.sites if site.host == host), None)
    target = parse_url(site.url if site and site.url else f"https://{f'[{host}]' if ':' in host else host}/")
    client = SafeClient(scope, target, token_file=settings.token_file, **(client_options or {}))
    return ownership.check_site(client)


def _site_info(
    client: SafeClient, site: SiteContent, preferences: Preferences, lookups: siteinfo.Lookups
) -> siteinfo.SiteInfo | None:
    """This is extra, so a fault in it must never cost anybody their scan."""
    try:
        return siteinfo.describe(site, client.address_of(site.base.host), use_outside=preferences.outside_lookups, lookups=lookups)
    except Exception:
        log.exception("The information about the site could not be put together")
        return None


def _run_check(check: Check, context: Context) -> Outcome:
    """Run one check. If it breaks, say so in the report instead of losing the whole scan."""
    try:
        return check.run(context)
    except WaptError as error:
        return Outcome(problems=[clean(str(error))])
    except Exception:
        log.exception("The %s check stopped unexpectedly", check.id)
        return Outcome(problems=["This check stopped because of a fault in WAPT itself."])


