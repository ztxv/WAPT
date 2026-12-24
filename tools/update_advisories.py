"""Refresh the list of known-vulnerable package versions that ships with WAPT.

    python tools/update_advisories.py

This is a maintenance script, not part of the scanner. It asks the public OSV database
(https://osv.dev) about the fixed list of packages below and writes
src/wapt/rules/advisories.json. WAPT itself only ever reads that file, so scans stay offline
and give the same answer every time. Nothing about your own projects is sent.

After running it, raise `version` in src/wapt/rules/guide.toml and run the tests.
"""

import json
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path

OUTPUT = Path(__file__).parent.parent / "src" / "wapt" / "rules" / "advisories.json"

# Packages that are common in quickly built web apps and that handle requests, logins or files.
PACKAGES = {
    "npm": """next react-server-dom-webpack react-server-dom-turbopack express axios vite lodash jsonwebtoken ws
        multer body-parser qs path-to-regexp node-fetch undici mongoose sequelize mysql2 nodemailer next-auth
        @auth/core better-auth @clerk/nextjs @clerk/backend @supabase/auth-js @sveltejs/kit nuxt astro hono fastify koa
        socket.io-parser sharp dompurify marked jspdf xlsx tar cross-spawn react-router @remix-run/node passport
        passport-saml ejs handlebars pug serialize-javascript form-data""".split(),
    "PyPI": """django flask fastapi starlette werkzeug jinja2 requests urllib3 aiohttp pyjwt python-jose cryptography
        pillow gunicorn python-multipart sqlalchemy streamlit gradio langchain flask-cors tornado""".split(),
}


def ask(ecosystem: str, name: str) -> list[dict]:
    found, page = [], None
    while True:
        query = {"package": {"name": name, "ecosystem": ecosystem}, **({"page_token": page} if page else {})}
        request = urllib.request.Request("https://api.osv.dev/v1/query", json.dumps(query).encode())
        with urllib.request.urlopen(request, timeout=30) as reply:
            data = json.load(reply)
        found += data.get("vulns", [])
        page = data.get("next_page_token")
        if not page:
            return found


def ranges(advisory: dict, ecosystem: str, name: str) -> list[list[str | None]]:
    """Return [first affected version, first fixed version] pairs. A fix of null means there is none."""
    pairs = []
    for affected in advisory.get("affected", []):
        package = affected.get("package", {})
        if package.get("ecosystem") != ecosystem or package.get("name", "").lower() != name.lower():
            continue
        for entry in affected.get("ranges", []):
            if entry["type"] not in ("SEMVER", "ECOSYSTEM"):
                continue
            start = None
            for event in entry["events"]:
                if "introduced" in event:
                    start = event["introduced"]
                elif "fixed" in event and start is not None:
                    pairs.append([start, event["fixed"]])
                    start = None
                elif "last_affected" in event:
                    start = None  # no exact fixed version, so leave it out rather than guess
            if start is not None:
                pairs.append([start, None])
    return sorted(pairs, key=str)


def summarise(job: tuple[str, str]) -> tuple[str, str, list[dict]]:
    ecosystem, name = job
    kept = []
    for advisory in ask(ecosystem, name):
        severity = advisory.get("database_specific", {}).get("severity", "")
        pairs = ranges(advisory, ecosystem, name)
        if severity in ("HIGH", "CRITICAL") and pairs and not advisory.get("withdrawn"):
            kept.append(
                {"id": advisory["id"], "summary": advisory.get("summary", ""), "severity": severity.lower(), "ranges": pairs}
            )
    return ecosystem, name, sorted(kept, key=lambda item: item["id"])


def main() -> None:
    jobs = [(ecosystem, name) for ecosystem, names in PACKAGES.items() for name in names]
    packages: dict[str, dict] = {ecosystem: {} for ecosystem in PACKAGES}
    with ThreadPoolExecutor(6) as pool:
        for ecosystem, name, kept in pool.map(summarise, jobs):
            packages[ecosystem][name] = kept
            print(f"{ecosystem:<5} {name:<32} {len(kept)}")
    data = {"source": "https://osv.dev", "updated": f"{datetime.now(UTC):%Y-%m-%d}", "packages": packages}
    OUTPUT.write_text(json.dumps(data, indent=1, sort_keys=True) + "\n", "utf-8", newline="\n")


if __name__ == "__main__":
    main()
