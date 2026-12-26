"""The command line. Run `wapt --help` to see every command."""

from __future__ import annotations

import argparse
import json
import logging
import sys
import tempfile
import threading
import time
import webbrowser
from dataclasses import replace
from pathlib import Path

from wapt import __version__, home, ownership, storage
from wapt.commands import command, install
from wapt.compare import compare_saved
from wapt.engine import FinishedScan, Settings, run_scan
from wapt.errors import WaptError
from wapt.kinds import DEFAULT_KIND, KINDS
from wapt.masking import RedactingFormatter, clean
from wapt.report import explanations, needs_a_look, site_facts, status_words, turned_off, verdict, when
from wapt.rulebook import load_rules
from wapt.scope import load_scope
from wapt.urls import guess_url, normalise_host, parse_url

NEEDS_DASHBOARD = f"The dashboard needs two more packages. Run: {install('fastapi', 'uvicorn')}"
WELCOME = """WAPT checks web apps you own for common security mistakes and explains the fixes.

Try one of these:
  {demo}
      Scans a deliberately insecure practice app and opens the report.
  {serve}
      Opens the dashboard, where you can scan your own apps.
  {scan}
      Scans an app that is running on this computer.

For every command: {help}"""
EXIT_OK, EXIT_WORSE, EXIT_REFUSED, EXIT_FAILED = 0, 1, 2, 3


def _settings(args: argparse.Namespace) -> Settings:
    return Settings(args.scope, args.scans, args.tokens)


def _show_progress(step: int, total: int, text: str) -> None:
    print(f"[{min(step + 1, total)}/{total}] {clean(text)}", flush=True)


def print_summary(scan: FinishedScan) -> int:
    result = scan.result
    print()
    print(verdict(result))
    if result["scan"]["error"]:
        print(result["scan"]["error"])
    print()
    for title, facts in site_facts(result):
        if title in ("Hosted by", "Built with"):
            print(f"  {title}: {', '.join(fact for fact, _ in facts)}")
    for finding in result["findings"]:
        look = " (needs a look)" if needs_a_look(finding) else ""
        print(f"  {finding['severity'].upper():<9} {finding['rule_id']:<12} {finding['title']}{look}")
        print(f"  {'':<22} {finding['location']}")
    print()
    for check in result["checks"]:
        print(f"  {check['title']:<34} {status_words(check)}")
        if check["status"] != "passed":
            for text in explanations(check):
                print(f"      {text}")
    if text := turned_off(result):
        print(f"  {text}")
    print()
    print(f"Report:  {scan.report.resolve()}")
    print(f"Data:    {(scan.folder / 'result.json').resolve()}")
    return EXIT_FAILED if result["scan"]["status"] == "failed" else EXIT_OK


def _scan(args: argparse.Namespace) -> int:
    settings = _settings(args)
    target = guess_url(args.address)
    if "://" not in args.address and target.path == "/":
        # Allow "scan myapp.example.com" when the scope file says where that site starts.
        site = next((s for s in load_scope(settings.scope_file).sites if s.host == target.host), None)
        target = parse_url(site.url) if site and site.url else target
    return print_summary(
        run_scan(str(target), settings, kind=args.kind, http_port=args.http_port, progress=_show_progress)
    )


def _demo(args: argparse.Namespace) -> int:
    from wapt.demo.server import run_demo

    version = "fixed" if args.fixed else "insecure"
    ports = (args.port, args.port + 1) if args.port else None
    with run_demo(version, ports) as demo:
        print(f"The {version} demo app is running at {demo.http_url} and {demo.https_url}")
        if args.serve:
            print(f"Scan it from another terminal window: {command(f'scan {demo.http_url}')}")
            print(f"Or type {demo.http_url} on the dashboard's New scan page.")
            print("Press Ctrl+C to stop it.", flush=True)
            while True:
                time.sleep(1)
        scan = run_scan(
            demo.https_url,
            _settings(args),
            http_port=demo.http_port,
            local_ca_file=demo.ca_file,
            progress=_show_progress,
        )
    code = print_summary(scan)
    print(f"\n{_what_happened(version, scan)}")
    if args.open:
        webbrowser.open(scan.report.resolve().as_uri())
    return code


def _what_happened(version: str, scan: FinishedScan) -> str:
    found = scan.result["summary"]["total"]
    if version == "fixed":
        return (
            "What just happened: WAPT started the repaired copy of its practice app on this computer, scanned it, and "
            f"stopped it again. It found {found or 'no'} problems, because every mistake in the insecure copy is fixed here.\n"
            f"Next, open the dashboard and scan an app of your own: {command('serve --open')}"
        )
    return (
        "What just happened: WAPT started a practice app with mistakes built in on this computer, scanned it, and "
        f"stopped it again. The {found} problems are in that app, not in yours.\n"
        f"Next, look through them in the dashboard: {command('serve --open')}\n"
        f"Or see how the repaired copy does: {command('demo --fixed')}"
    )


def _serve(args: argparse.Namespace) -> int:
    try:
        from wapt.api.app import make_server
    except ImportError:
        raise WaptError(NEEDS_DASHBOARD) from None

    load_scope(args.scope)  # say so now if the scope file is missing or wrong
    server, listener = make_server(_settings(args), args.port)
    address = f"http://127.0.0.1:{listener.getsockname()[1]}/"
    print(f"WAPT dashboard:  {address}")
    print(f"Plain view:      {address}plain")
    print("Press Ctrl+C to stop.", flush=True)
    if args.open:
        threading.Timer(1, webbrowser.open, [address]).start()
    try:
        server.run(sockets=[listener])
    finally:
        storage.empty_bin(args.scans)  # scans that were deleted and not brought back
    return EXIT_OK


def _self_scan(args: argparse.Namespace) -> int:
    try:
        from wapt.api.app import run_in_background
    except ImportError:
        raise WaptError(NEEDS_DASHBOARD) from None

    settings = _settings(args)
    # The dashboard gets an empty results folder, so past scans can't change what WAPT sees.
    with tempfile.TemporaryDirectory(prefix="wapt-self-") as empty, run_in_background(
        replace(settings, scans_dir=Path(empty)), args.port
    ) as port:
        print(f"The dashboard is running at http://localhost:{port}/. WAPT will now scan it.")
        scan = run_scan(f"http://localhost:{port}/", settings, progress=_show_progress)
    return print_summary(scan)


def _source(args: argparse.Namespace) -> int:
    from wapt.source import run_source_scan

    return print_summary(run_source_scan(args.folder, _settings(args)))


def _token(args: argparse.Namespace) -> int:
    host = parse_url(args.host).host if "://" in args.host else normalise_host(args.host)
    token = ownership.create_token(host, args.tokens, renew=args.new)
    print(ownership.instructions(host, token))
    if not load_scope(args.scope).allows(host):
        print(f"\nNote: {host} isn't in {args.scope} yet. Add it there, or on the dashboard's New scan page.")
    return EXIT_OK


def _scope(args: argparse.Namespace) -> int:
    scope = load_scope(args.scope)
    print(f"Scope file: {scope.path.resolve()}")
    for site in scope.sites:
        print(f"  {site.host:<32} {site.name}" + (f"  {site.url}" if site.url else ""))
    if not scope.sites:
        print("  No sites are listed, so every scan will be refused.")
    return EXIT_OK


def _rules(args: argparse.Namespace) -> int:
    for rule in load_rules().rules.values():
        print(f"{rule.id:<13}{rule.severity:<10}{rule.title}")
    return EXIT_OK


def _history(args: argparse.Namespace) -> int:
    scans = storage.list_scans(args.scans)
    for item in scans:
        scan, total = item["scan"], item["summary"]["total"]
        print(f"{scan['id']}  {when(scan['started_at']):<22}  {scan['status']:<11}{total:>3} found  {scan['target']}")
    if not scans:
        print("No past scans yet.")
    return EXIT_OK


_GROUPS = {"fixed": "Fixed", "still_there": "Still there", "new": "New", "not_checked": "Not checked this time"}


def _compare(args: argparse.Namespace) -> int:
    comparison = compare_saved(args.scans, args.older, args.newer)
    if args.json:
        print(json.dumps(comparison, indent=2))
        return EXIT_OK
    older, newer, summary = comparison["older"], comparison["newer"], comparison["summary"]
    print(newer["target"])
    print(f"Older scan: {older['id']}, {when(older['started_at'])}")
    print(f"Newer scan: {newer['id']}, {when(newer['started_at'])}\n")
    print(", ".join(f"{summary[name]} {title.lower()}" for name, title in _GROUPS.items()))
    for note in comparison["notes"]:
        print(note)
    for name, title in _GROUPS.items():
        if comparison[name]:
            print(f"\n{title}")
        for finding in comparison[name]:
            print(f"  {finding['severity'].upper():<9} {finding['rule_id']:<12} {finding['title']}")
            print(f"  {'':<22} {finding['location']}")
            if finding["reason"]:
                print(f"  {'':<22} {finding['reason']}")
    return EXIT_OK


def _benchmark(args: argparse.Namespace) -> int:
    from wapt.benchmark import runner, tables

    numbers = runner.run_benchmark(lambda text: print(text, flush=True))
    print()
    print(tables.as_text(numbers))
    if args.update:
        tables.save(numbers)
        print("\nSaved these numbers, and put them in README.md.")
        return EXIT_OK
    worse = runner.worse_than_before(numbers, runner.saved_numbers())
    if worse:
        print("\nWorse than the saved numbers:")
        print("\n".join(f"  {line}" for line in worse))
        return EXIT_WORSE
    if numbers != runner.saved_numbers():
        print("\nDifferent from the saved numbers, but not worse. Run this again with --update to save them.")
    else:
        print("\nThe same as the saved numbers.")
    return EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="wapt",
        description="Checks web apps you own for common security mistakes and explains the fixes.",
    )
    parser.add_argument("--version", action="version", version=f"WAPT {__version__}")
    parser.add_argument("--scope", type=Path, help="scope file (default: scope.toml in WAPT's folder)")
    parser.add_argument("--scans", type=Path, help="folder for results (default: scans in WAPT's folder)")
    parser.add_argument("--tokens", type=Path, help=argparse.SUPPRESS)
    parser.add_argument("--verbose", action="store_true", help="show every request")
    commands = parser.add_subparsers(dest="command", metavar="command")

    scan = commands.add_parser("scan", help="scan a site from the scope file")
    scan.add_argument("address", help="for example http://localhost:3000")
    kinds = ", ".join(f"{kind.id} (up to {kind.max_pages} page{'s' if kind.max_pages > 1 else ''})" for kind in KINDS.values())
    scan.add_argument("--kind", choices=list(KINDS), default=DEFAULT_KIND, help=f"how much to look at: {kinds}. Default: {DEFAULT_KIND}")
    scan.add_argument("--http-port", type=int, help="port that answers plain HTTP, if the site's HTTPS port isn't 443")
    scan.set_defaults(run=_scan)

    demo = commands.add_parser("demo", help="start a demo app, scan it and save the report")
    demo.add_argument("--fixed", action="store_true", help="use the fixed app instead of the insecure one")
    demo.add_argument("--open", action="store_true", help="open the report in your browser")
    demo.add_argument("--serve", action="store_true", help="only run the app, so you can scan it yourself")
    demo.add_argument("--port", type=int, help="port for HTTP; HTTPS uses the next one up")
    demo.set_defaults(run=_demo)

    serve = commands.add_parser("serve", help="start the dashboard")
    serve.add_argument("--port", type=int, default=8787, help="default: 8787")
    serve.add_argument("--open", action="store_true", help="open the dashboard in your browser")
    serve.set_defaults(run=_serve)

    self_scan = commands.add_parser("self-scan", help="start the dashboard and run WAPT against it")
    self_scan.add_argument("--port", type=int, default=8786, help="default: 8786")
    self_scan.set_defaults(run=_self_scan)

    source = commands.add_parser("source", help="look through a project folder for things that need a look")
    source.add_argument("folder", type=Path, help="for example ../my-app")
    source.set_defaults(run=_source)

    comparison = commands.add_parser("compare", help="show what changed between two scans of the same site")
    comparison.add_argument("older", nargs="?", help="a scan id from the history command. One id is compared with the scan before it")
    comparison.add_argument("newer", nargs="?", help="another scan id. Without any ids, it compares the latest two scans")
    comparison.add_argument("--json", action="store_true", help="print the comparison as JSON")
    comparison.set_defaults(run=_compare)

    benchmark = commands.add_parser("benchmark", help="measure what WAPT catches and misses in its own sample apps")
    benchmark.add_argument("--update", action="store_true", help="save the numbers and put them in README.md")
    benchmark.set_defaults(run=_benchmark)

    token = commands.add_parser("token", help="make the token that proves a site is yours")
    token.add_argument("host", help="for example myapp.example.com")
    token.add_argument("--new", action="store_true", help="replace the existing token")
    token.set_defaults(run=_token)

    commands.add_parser("scope", help="show which sites can be scanned").set_defaults(run=_scope)
    commands.add_parser("rules", help="list every rule").set_defaults(run=_rules)
    commands.add_parser("history", help="list past scans").set_defaults(run=_history)
    return parser


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        # Older Windows consoles can't print every character. Show "?" instead of crashing.
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    args = build_parser().parse_args(argv)
    if args.command is None:
        print(WELCOME.format(
            demo=command("demo --open"), serve=command("serve --open"),
            scan=command("scan http://localhost:3000"), help=command("--help"),
        ))  # fmt: skip
        return EXIT_OK
    handler = logging.StreamHandler()
    handler.setFormatter(RedactingFormatter("%(name)s: %(message)s"))
    logger = logging.getLogger("wapt")
    logger.handlers = [handler]
    logger.setLevel(logging.INFO if args.verbose else logging.WARNING)
    try:
        home.fill_in(args)
        return args.run(args)
    except WaptError as error:
        print(clean(str(error), limit=2000), file=sys.stderr)
        return EXIT_REFUSED
    except KeyboardInterrupt:
        print("Stopped.", file=sys.stderr)
        return EXIT_REFUSED
