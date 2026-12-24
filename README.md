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
OWASP or CWE reference. A check only says "Passed" if it looked
at something and missed nothing. Otherwise it says "Partly checked", "Nothing to check" or "Couldn't check", and why.
None of those are passes.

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

## How accurate is it?

These numbers are measured, not claimed. WAPT's repository holds three small sample apps: React with Express, Next.js with Supabase, and FastAPI. Each has a clean version, plus copies that each have one flaw planted in them. `python -m wapt benchmark` runs WAPT on all of them, offline, and counts what it caught.

**These are WAPT's own sample apps, so results on your app will be different, and probably worse.** WAPT and the apps were written together, and some rules were improved after seeing these results. Some flaws were planted knowing that WAPT can't find them, and they count as misses.

<!-- benchmark numbers: written by python -m wapt benchmark --update -->
**22 of 46 planted flaws caught, 24 missed (10 of those are kinds of flaw WAPT has no rule for).**
20 false alarms on the 3 clean apps.

| Rule | What it looks for | Caught | Missed | False alarms |
| --- | --- | --- | --- | --- |
| COOKIES-001 | Login cookie can be sent without encryption | 1 | 0 | 0 |
| COOKIES-002 | Scripts can read the login cookie | 0 | 1 | 0 |
| COOKIES-003 | Other sites can use the login cookie | 1 | 1 | 0 |
| COOKIES-004 | Cookie is missing safety flags | not measured | not measured | 0 |
| CORS-001 | Any website can read your logged-in users' data | 1 | 2 | 0 |
| CORS-002 | Pages with a hidden origin can read logged-in users' data | not measured | not measured | 0 |
| CORS-003 | Any website can read this API's public answers | 1 | 0 | 0 |
| FILES-001 | Your .env settings file is public | 1 | 0 | 0 |
| FILES-002 | Your Git folder is public | not measured | not measured | 0 |
| FILES-003 | A copy of your database is public | 1 | 2 | 0 |
| FILES-004 | Your original source code can be read | 2 | 0 | 0 |
| HEADERS-001 | No Content Security Policy | 1 | 0 | 0 |
| HEADERS-002 | Content Security Policy is too loose | 1 | 0 | 0 |
| HEADERS-003 | Browsers aren't told to always use HTTPS | 1 | 0 | 0 |
| HEADERS-004 | The always-use-HTTPS setting expires too soon | 1 | 0 | 0 |
| HEADERS-005 | Other sites can show this site inside theirs | 2 | 0 | 0 |
| HEADERS-006 | Browsers may guess file types | 2 | 0 | 0 |
| HEADERS-007 | No referrer policy is set | 1 | 0 | 0 |
| HEADERS-008 | Full page addresses are shared with other sites | 1 | 0 | 0 |
| HTTPS-001 | The site also works without encryption | 1 | 0 | 0 |
| SECRETS-001 | Secret key in code that anyone can read | 2 | 0 | 0 |
| SECRETS-002 | Test-mode secret key in public code | not measured | not measured | 0 |
| SECRETS-003 | Google API key may need restrictions | not measured | not measured | 0 |
| SECRETS-004 | This might be a secret key | not measured | not measured | 0 |
| SOURCE-001 | API route with no visible login check | 0 | 3 | 12 |
| SOURCE-002 | Input is used with no visible check | 1 | 2 | 8 |
| SOURCE-003 | Database table without row-level security | 1 | 0 | 0 |
| SOURCE-004 | Outdated package with known security holes | 3 | 0 | 0 |
| SOURCE-005 |  | 0 | 2 | 0 |
| SOURCE-006 |  | 0 | 3 | 0 |
| SOURCE-007 |  | 0 | 3 | 0 |
| SOURCE-008 |  | 0 | 2 | 0 |
| No rule | Flaws WAPT has no rule for | 0 | 10 | 0 |

Flaws it missed completely:

- A database backup was left in the static folder (fastapi, FILES-003)
- Someone can guess passwords as fast as they like (fastapi, SOURCE-005)
- Login answers faster when nobody has that email (fastapi, SOURCE-008)
- Anyone can delete any item without logging in (fastapi, SOURCE-001)
- Editing an item sets any field that was sent, including the owner (fastapi, SOURCE-002)
- Anyone logged in can see and end anyone's loan (fastapi, no rule for this)
- Search text is pasted into an SQL command (fastapi, no rule for this)
- Passwords are stored with a fast hash that is easy to crack (fastapi, no rule for this)
- The photo address can be changed to download any file on the server (fastapi, no rule for this)
- Row-level security is on, but the rule lets everyone read every note (nextjs, no rule for this)
- The export route sends every note to anyone (nextjs, SOURCE-001)
- A shared widget route answers every website, with the visitor's login (nextjs, SOURCE-007, CORS-001)
- Any signed-in person can read any note, because the route uses the admin client (nextjs, no rule for this)
- The sign-in link can send people to any website (nextjs, no rule for this)
- The API lets every website read a logged-in visitor's data (react-express, CORS-001, SOURCE-007)
- The whole project folder is public, including the database file potluck.db (react-express, FILES-003)
- Someone can guess passwords as fast as they like (react-express, SOURCE-005)
- The login cookie has no HttpOnly or SameSite (react-express, SOURCE-006, COOKIES-002, COOKIES-003)
- Login answers faster when nobody has that email (react-express, SOURCE-008)
- Editing an event saves whatever was sent (react-express, SOURCE-002)
- A route added later lists every user to anyone (react-express, SOURCE-001)
- Anyone logged in can open anyone's event by changing the number in the address (react-express, no rule for this)
- Search text is pasted into an SQL command (react-express, no rule for this)
- Event notes are shown as HTML without being cleaned (react-express, no rule for this)
<!-- end of benchmark numbers -->

If a change makes WAPT miss a flaw it used to catch, or raise a new false alarm, the tests on GitHub fail.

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
