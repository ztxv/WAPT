# WAPT

WAPT checks web apps you own for common security mistakes, shows the evidence, and explains each fix in plain
English. It's aimed at apps built quickly with AI tools, where things like a public `.env` file or a secret key in
the front-end code are easy to miss.

It's defensive only: it reads public pages, slowly, and never exploits anything. There's no AI inside. Every check is
a fixed rule, so the same app always gets the same report.

![The dashboard after scanning the insecure demo app](docs/images/dashboard.png)

Sample reports are in [`examples/`](examples). Download a `report.html` and open it in a browser.

## What it checks

| Area | Examples |
|---|---|
| Security headers | Missing Content Security Policy, HSTS, or protection against being framed |
| Exposed files | `.env`, `.git`, database backups, source maps |
| Cookies and HTTPS | Login cookies without `Secure`, `HttpOnly` or `SameSite`; HTTP that doesn't redirect to HTTPS |
| Front-end secrets | Secret keys in JavaScript, told apart from keys that are meant to be public |
| CORS | APIs that let any website read a logged-in visitor's data |
| Source code | Routes with no visible login or input check, Supabase tables without row-level security, outdated packages |

Each finding has a severity, a confidence level, where it was found, the evidence, why it matters, how to fix it, and an
OWASP or CWE reference. If a check can't run, the report says "Couldn't check". It never counts as a pass.

Source code findings are all marked "Needs a look", because rules can't truly understand code.

## Try it

You need [Python](https://www.python.org/downloads/) 3.12 or newer and [Git](https://git-scm.com/downloads). You don't need Node.

**Windows (PowerShell)**

```powershell
git clone https://github.com/ztxv/WAPT.git
cd WAPT
py -m venv .venv
.\.venv\Scripts\python -m pip install -e ".[all]"
.\.venv\Scripts\python -m wapt demo --open
```

**Mac**

```bash
git clone https://github.com/ztxv/WAPT.git
cd WAPT
python3 -m venv .venv
./.venv/bin/python -m pip install -e ".[all]"
./.venv/bin/python -m wapt demo --open
```

The last command starts a deliberately insecure demo app on your computer, scans it, and opens the report.
Add `--fixed` to scan the repaired version, which should come back clean.

To start the dashboard, use the same `python` path:

```
python -m wapt serve --open
```

Other commands, all starting with `python -m wapt`:

| Command | What it does |
|---|---|
| `scan http://localhost:3000` | Scan your own app while it runs on your computer |
| `source path/to/project` | Look through a project's source code |
| `self-scan` | Scan WAPT's own dashboard |
| `rules` | List every rule |

### Scanning a site of yours that's online

1. Add the site to `scope.toml` by hand. The file has an example.
2. Run `python -m wapt token myapp.example.com`. It creates a token and says where to put it: a DNS TXT record or a
   small file on the site.
3. Run `python -m wapt scan https://myapp.example.com/`.

## How it stays safe

These rules live in the engine, so the dashboard and API can't get around them. Each one has tests.

- **Scope.** WAPT only contacts hosts listed in `scope.toml`, which ships with only `localhost`. It doesn't follow
  links or redirects anywhere else.
- **Proof of ownership.** A site that isn't on your computer needs a token that only its owner could publish. No token,
  no scan.
- **No address tricks.** WAPT looks a site's address up once, checks it, and connects to exactly that address. A public
  name can't be used to reach a private network.
- **Gentle.** Read-only requests, 5 a second and 200 in total by default, with fixed maximums. The user agent honestly
  says it's WAPT.
- **Secrets stay hidden.** Keys are masked before they reach any report, log or screen. WAPT never tests whether a key
  works.
- **Scanned sites aren't trusted.** Their text is escaped everywhere, and the report's own security policy blocks all
  scripts.
- **The dashboard is local.** It only listens on `127.0.0.1`, checks the `Host` and `Origin` headers, and needs a session
  token to start a scan.

WAPT also scans itself. The first run found four problems in its own dashboard. They are now fixed:
[before](examples/self-scan-before-fixes/report.html) and [after](examples/self-scan/report.html).

## How it fits together

```mermaid
flowchart LR
  CLI[Command line] --> Engine
  Dashboard[React dashboard] --> API[Local API] --> Engine
  Rules[(Rule files)] --> Engine
  Scope[(scope.toml)] --> Engine
  Engine --> Client[Safe HTTP client] --> Site[Your site]
  Engine --> Results[(JSON results)]
  Engine --> Report[HTML report]
  Results --> API
```

| Folder | What's there |
|---|---|
| `src/wapt/` | The engine. `client.py` is the only engine file that opens connections |
| `src/wapt/checks/` | One file for each area above |
| `src/wapt/source/` | Source code mode |
| `src/wapt/rules/` | The text, severity and references for every rule |
| `src/wapt/api/` | A small FastAPI layer on top of the engine |
| `src/wapt/demo/` | The insecure and fixed demo apps |
| `dashboard/` | The React and TypeScript source. The built copy is in `src/wapt/web/` |

The engine works without the API or dashboard. Results are JSON in a
[documented format](docs/results-format.md), and [`DECISIONS.md`](DECISIONS.md) explains the main choices.

<img src="docs/images/phone.png" alt="One finding on a phone-sized screen" width="280">

## What it can't detect

A clean report doesn't prove an app is secure. WAPT can't find:

- **Anything behind a login.** It only sees what a logged-out visitor sees.
- **Broken permissions**, such as one user being able to open another user's orders.
- **Injection flaws**, such as SQL injection or cross-site scripting. Testing for those means sending attacks,
  which WAPT doesn't do.
- **Mistakes in how the app is meant to work**, such as a discount code that can be used twice.
- **Content drawn by JavaScript.** It reads pages and script files but doesn't run them like a browser.
- **Every key format or package.** It knows common key formats, and high and critical problems in 69 common packages.
  `npm audit` and `pip-audit` cover far more.

It's a first check. It doesn't replace a professional security test.

## Development

```
python -m pip install -e ".[dev]"
python -m pytest
```

To change the dashboard, use Node 22 or newer. Run `npm ci` and then `npm run build` inside `dashboard/`.
To refresh the list of outdated packages, run `python tools/update_advisories.py`.
