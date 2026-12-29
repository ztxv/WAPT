<div align="center">

<img src="docs/images/logo.svg" width="84" height="84" alt="WAPT logo: an eye with a colored iris">

# WAPT

**Find the holes before somebody else does.**

A security scanner for web apps you own. It runs on your computer, shows the evidence for every problem, and explains each fix in plain English. Made for apps built fast with AI tools, where a public `.env` file or a secret key in the front-end code is easy to miss.

[![Tests](https://github.com/ztxv/WAPT/actions/workflows/tests.yml/badge.svg)](https://github.com/ztxv/WAPT/actions/workflows/tests.yml)
![Version 1.1.1](https://img.shields.io/badge/version-1.1.1-f4525c)
![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-local%20API-009688?logo=fastapi&logoColor=white)
![React 19](https://img.shields.io/badge/React-19-61DAFB?logo=react&logoColor=black)
![TypeScript](https://img.shields.io/badge/TypeScript-dashboard-3178C6?logo=typescript&logoColor=white)
![Read-only](https://img.shields.io/badge/scans-read--only-549ceb)
![Telemetry: none](https://img.shields.io/badge/telemetry-none-f0c648)
[![License: MIT](https://img.shields.io/badge/license-MIT-9ca5af)](LICENSE)

[Quick start](#quick-start) &nbsp;·&nbsp; [What it checks](#what-it-checks) &nbsp;·&nbsp; [Using it](#using-it) &nbsp;·&nbsp; [Safety](#how-it-stays-safe) &nbsp;·&nbsp; [Accuracy](#how-accurate-is-it) &nbsp;·&nbsp; [Limits](#what-it-cant-detect)

</div>

<p align="center">
  <img src="docs/images/hero.png" width="860" alt="The WAPT dashboard in dark mode after a scan: an eye whose iris shows 18 problems by severity, next to a public .env file with the steps to fix it. The same scan in light mode on a phone.">
</p>

<p align="center"><sub>WAPT scanning its own practice app. Every key, file and flaw in it is fake.</sub></p>

---

## About

You ship something in a weekend with an AI assistant, it works, and you move on. Meanwhile the database backup is sitting
in the public folder. WAPT looks at your app the way a stranger would, and tells you what they'd find.

It's defensive only. It reads public pages, slowly, and never exploits anything. There's no AI inside: every check is a
fixed rule, so the same app always gets the same report.

> [!IMPORTANT]
> Only scan sites you own. WAPT asks for proof before it scans anything that isn't on your own computer.

## Features

- 👁️ **One look tells you how bad it is.** The iris fills with your problems by severity, and the list starts with the worst.
- 🧾 **Evidence, not guesses.** Every finding says where it is, what WAPT saw, why it matters, how sure it is, and which OWASP or
  CWE entry it belongs to.
- 🤖 **Copy prompt.** One click puts everything a coding assistant needs on your clipboard.
- ✅ **Check again.** When the fix is live, WAPT looks at just that problem and says if it's gone.
- 🔎 **Source code mode.** Points at routes with no login check, logins with no limit on attempts, and outdated packages.
- 🧭 **About this site.** Who hosts it and what it's built with, with the reason behind every "probably".
- 📄 **Reports that work anywhere.** Each scan is saved as one HTML file that opens without WAPT.
- 🔒 **Private.** No account, no cloud, no tracking. Results stay on your computer.

## Quick start

You need [Python](https://www.python.org/downloads/) 3.12 or newer and [Git](https://git-scm.com/downloads). You don't need Node.

### Windows (PowerShell)

```powershell
git clone https://github.com/ztxv/WAPT.git
cd WAPT
py -m pip install --user pipx
py -m pipx install --editable ".[all]"
py -m pipx ensurepath
```

### Mac

With [Homebrew](https://brew.sh/):

```bash
git clone https://github.com/ztxv/WAPT.git
cd WAPT
brew install pipx
pipx install --editable ".[all]"
pipx ensurepath
```

### Then

Close that window and open a new one. See it work on a deliberately insecure practice app first:

```
wapt demo --open
```

Then open the dashboard and scan your own:

```
wapt serve --open
```

Type the address your app runs at, such as `http://localhost:3000`, and press **Start scan**.

Keep the `WAPT` folder where it is, because the `wapt` command runs from it. To update, run `git pull` in that folder. If WAPT
then says a package is missing, run `pipx reinstall wapt` too (`py -m pipx reinstall wapt` on Windows).

Want to look before installing? Sample reports are in [`examples/`](examples). Download that folder and open `index.html`.

## What it checks

| | Area | Examples |
|:--:|---|---|
| 🛡️ | **Security headers** | Missing Content Security Policy or HSTS, or no protection against being framed |
| 📂 | **Exposed files** | `.env`, `.git`, database backups, source maps |
| 🍪 | **Cookies** | Login cookies without `Secure`, `HttpOnly` or `SameSite` |
| 🔐 | **HTTPS** | HTTP that doesn't redirect to HTTPS |
| 🔑 | **Front-end secrets** | Secret keys in JavaScript, told apart from keys that are meant to be public |
| 🌐 | **CORS** | APIs that let any website read a logged-in visitor's data |
| 🗄️ | **Open database** (off at first) | Supabase and Firebase tables that anyone can read. WAPT asks for names and counts, never for what's in a table |
| 🔌 | **Open ports** (off at first) | Databases and remote logins your server leaves open to the internet. Only for a server of your own, not one that a company such as Vercel shares between sites |
| 💻 | **Source code** | Routes with no visible login or input check, unsafe login code, open CORS, Supabase tables without row-level security, outdated packages |

A check only says "Passed" if it looked at something and missed nothing. Otherwise it says "Partly checked", "Nothing to
check" or "Couldn't check", and why. None of those are passes. Source code findings are all marked "Needs a look", because
rules can't truly understand code.

<table>
  <tr>
    <td width="50%"><img src="docs/images/new-scan.png" alt="The New scan page: a closed eye, an address field, and the choice between light, standard and deep"></td>
    <td width="50%"><img src="docs/images/open-ports.png" alt="A Redis database open without a password on port 6379, with the evidence"></td>
  </tr>
  <tr>
    <td align="center"><sub>Pick how far to look</sub></td>
    <td align="center"><sub>An open database, on a pretend server</sub></td>
  </tr>
  <tr>
    <td><img src="docs/images/settings.png" alt="The Settings page, with a switch for each check"></td>
    <td><img src="docs/images/light.png" alt="A finished scan in light mode"></td>
  </tr>
  <tr>
    <td align="center"><sub>Choose what gets checked</sub></td>
    <td align="center"><sub>Light mode</sub></td>
  </tr>
</table>

## Using it

### Three kinds of scan

| | Looks at | At most | Open ports, if on |
|---|---|---|---|
| **Light** | The first page only: headers, cookies and HTTPS | 1 page, 20 requests | 20 ports |
| **Standard** | Every check that's on in Settings | 10 pages, 200 requests | 100 ports |
| **Deep** | The same, with a longer list of files that shouldn't be public | 25 pages, 500 requests | 1,000 ports |

They only differ in how much they look at. None of them attacks anything.

### Scanning a site that's online

Type its address on **New scan**. The first time, WAPT shows a DNS record that only the site's owner can add. Add it where your
domain is managed, then press the button to check. You only do this once per site. You need a domain of your own: a free address
such as `something.vercel.app` can't be proven this way.

### Settings

Turn each check on or off, and list pages WAPT must never open. `/admin` covers everything under it, on every site. A report
always names the checks that were off and the pages that were skipped, so neither looks like a pass.

### Every command

| Command | What it does |
|---|---|
| `wapt serve --open` | Open the dashboard |
| `wapt demo --open` | Scan the practice app. Add `--fixed` for the repaired version, which comes back clean |
| `wapt scan http://localhost:3000` | Scan your own app while it runs. Add `--kind light` or `--kind deep` to change how far it looks |
| `wapt source path/to/project` | Look through a project's source code |
| `wapt compare` | Show what changed since the scan before: fixed, still there, new, and not checked this time |
| `wapt token myapp.example.com` | Make the DNS record that proves a site is yours |
| `wapt scope` | Show which sites can be scanned |
| `wapt history` | List past scans |
| `wapt rules` | List every rule |
| `wapt benchmark` | Measure what WAPT catches and misses in its own sample apps |
| `wapt self-scan` | Scan WAPT's own dashboard |

Scans are saved in the `scans` folder inside `WAPT`. Open `index.html` there to see every report, even when nothing is running.
To send one to someone, use **Download report** in the dashboard.

## How it stays safe

These rules live in the engine, so the dashboard and API can't get around them. Each one has tests.

- **Scope.** WAPT only contacts hosts listed in `scope.toml`, which starts with only `localhost`. It doesn't follow
  links or redirects anywhere else. Your own list of sites is saved there too, so don't publish that file.
- **Proof of ownership.** Before the first scan of a site that isn't on your computer, WAPT looks for a DNS record that only
  the site's owner can add, and refuses without it. Verified sites are saved in `.wapt/proofs.json`, so you only do this once.
  To take that back, delete the site's entry there.
- **Nothing is told to anybody else.** Outside lookups are off until you turn them on in Settings. Then WAPT asks rdap.org and
  crt.sh about the domain's name and Shodan about the server's address. They never get findings or keys.
- **No address tricks.** WAPT looks a site's address up once, checks it, and connects to exactly that address. A public
  name can't be used to reach a private network.
- **Gentle.** Read-only requests, 5 a second and 200 in total for a standard scan, with fixed maximums. The user agent honestly
  says it's WAPT.
- **Secrets stay hidden.** Keys are masked before they reach any report, log or screen. WAPT never tests whether a key
  works.
- **Scanned sites aren't trusted.** Their text is escaped everywhere, and the report's own security policy blocks all
  scripts.
- **The dashboard is local.** It only listens on `127.0.0.1`, checks the `Host` and `Origin` headers, and needs a session
  token to start, add, change or delete anything.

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
| `src/wapt/` | The engine. `client.py` is the only file that contacts the site you scan |
| `src/wapt/checks/` | One file for each area above |
| `src/wapt/source/` | Source code mode |
| `src/wapt/benchmark/` | The sample apps with planted flaws, and what WAPT should find in each |
| `src/wapt/rules/` | The text, severity and references for every rule |
| `src/wapt/api/` | A small FastAPI layer on top of the engine |
| `src/wapt/theme.css`, `archivo.woff2` | Every color, font, spacing step and speed, for the dashboard and the reports |
| `src/wapt/demo/` | The insecure and fixed demo apps |
| `dashboard/` | The React and TypeScript source. The built copy is in `src/wapt/web/` |

The engine works without the API or dashboard. Results are JSON in a
[documented format](docs/results-format.md), and [`DECISIONS.md`](DECISIONS.md) explains the main choices.

## How accurate is it?

These numbers are measured, not claimed. WAPT's repository holds five small sample apps: React with Express, Next.js with Supabase, FastAPI, and two that check passwords with their own code, in Express and Flask. Those two are only measured on their source code. Each app has a clean version, plus copies that each have one flaw planted in them. `wapt benchmark` runs WAPT on all of them, offline, and counts what it caught.

**These are WAPT's own sample apps, so results on your app will be different, and probably worse.** WAPT and the apps were written together, and some rules were improved after seeing these results. Some flaws were planted knowing that WAPT can't find them, and they count as misses.

<!-- benchmark numbers: written by wapt benchmark --update -->
**43 of 55 planted flaws caught, 12 missed (10 of those are kinds of flaw WAPT has no rule for).**
1 false alarm on the 5 clean apps.

<details>
<summary>Every rule, and every flaw it missed</summary>

| Rule | What it looks for | Caught | Missed | False alarms |
| --- | --- | --- | --- | --- |
| COOKIES-001 | Login cookie can be sent without encryption | 1 | 0 | 0 |
| COOKIES-002 | Scripts can read the login cookie | 0 | 1 | 0 |
| COOKIES-003 | Other sites can use the login cookie | 1 | 1 | 0 |
| COOKIES-004 | Cookie is missing safety flags | not measured | not measured | 0 |
| CORS-001 | Any website can read your logged-in users' data | 2 | 1 | 0 |
| CORS-002 | Pages with a hidden origin can read logged-in users' data | not measured | not measured | 0 |
| CORS-003 | Any website can read this API's public answers | 1 | 0 | 0 |
| DATABASE-001 | Anyone can read private details in your database | not measured | not measured | 0 |
| DATABASE-002 | A table that sounds private can be read by anyone | not measured | not measured | 0 |
| DATABASE-003 | Some tables can be read by anyone | not measured | not measured | 0 |
| DATABASE-004 | Anyone can read your whole Firebase database | not measured | not measured | 0 |
| FILES-001 | Your .env settings file is public | 1 | 0 | 0 |
| FILES-002 | Your Git folder is public | not measured | not measured | 0 |
| FILES-003 | A copy of your database is public | 1 | 2 | 0 |
| FILES-004 | Your original source code can be read | 2 | 0 | 0 |
| FILES-005 | A file with a private key or login is public | not measured | not measured | 0 |
| HEADERS-001 | No Content Security Policy | 1 | 0 | 0 |
| HEADERS-002 | Content Security Policy is too loose | 1 | 0 | 0 |
| HEADERS-003 | Browsers aren't told to always use HTTPS | 1 | 0 | 0 |
| HEADERS-004 | The always-use-HTTPS setting expires too soon | 1 | 0 | 0 |
| HEADERS-005 | Other sites can show this site inside theirs | 2 | 0 | 0 |
| HEADERS-006 | Browsers may guess file types | 2 | 0 | 0 |
| HEADERS-007 | No referrer policy is set | 1 | 0 | 0 |
| HEADERS-008 | Full page addresses are shared with other sites | 1 | 0 | 0 |
| HTTPS-001 | The site also works without encryption | 1 | 0 | 0 |
| PORTS-001 | A database on your server is open without a password | not measured | not measured | 0 |
| PORTS-002 | Anyone can take control of your server | not measured | not measured | 0 |
| PORTS-003 | Your database can be reached from the internet | not measured | not measured | 0 |
| PORTS-004 | Remote control of your server is open to everyone | not measured | not measured | 0 |
| PORTS-005 | SSH or FTP login is open to everyone | not measured | not measured | 0 |
| PORTS-006 | Other services on your server answer from the internet | not measured | not measured | 0 |
| PORTS-007 | Open ports that WAPT doesn't recognise | not measured | not measured | 0 |
| PORTS-008 | The ports for web pages are open | not measured | not measured | 0 |
| SECRETS-001 | Secret key in code that anyone can read | 2 | 0 | 0 |
| SECRETS-002 | Test-mode secret key in public code | not measured | not measured | 0 |
| SECRETS-003 | Google API key may need restrictions | not measured | not measured | 0 |
| SECRETS-004 | This might be a secret key | not measured | not measured | 0 |
| SOURCE-001 | API route with no visible login check | 7 | 0 | 1 |
| SOURCE-002 | Input is used with no visible check | 3 | 0 | 0 |
| SOURCE-003 | Database table without row-level security | 1 | 0 | 0 |
| SOURCE-004 | Outdated package with known security holes | 3 | 0 | 0 |
| SOURCE-005 | Login with no visible limit on attempts | 5 | 0 | 0 |
| SOURCE-006 | Login cookie made without all its safety settings | 3 | 0 | 0 |
| SOURCE-007 | Any website is allowed, logins included | 3 | 0 | 0 |
| SOURCE-008 | Login answers faster when the account doesn't exist | 4 | 0 | 0 |
| No rule | Flaws WAPT has no rule for | 0 | 10 | 0 |

Flaws it missed completely:

- A database backup was left in the static folder (fastapi, FILES-003)
- Anyone logged in can see and end anyone's loan (fastapi, no rule for this)
- Search text is pasted into an SQL command (fastapi, no rule for this)
- Passwords are stored with a fast hash that is easy to crack (fastapi, no rule for this)
- The photo address can be changed to download any file on the server (fastapi, no rule for this)
- Row-level security is on, but the rule lets everyone read every note (nextjs, no rule for this)
- Any signed-in person can read any note, because the route uses the admin client (nextjs, no rule for this)
- The sign-in link can send people to any website (nextjs, no rule for this)
- The whole project folder is public, including the database file potluck.db (react-express, FILES-003)
- Anyone logged in can open anyone's event by changing the number in the address (react-express, no rule for this)
- Search text is pasted into an SQL command (react-express, no rule for this)
- Event notes are shown as HTML without being cleaned (react-express, no rule for this)

</details>
<!-- end of benchmark numbers -->

The database and port checks aren't in those numbers. They're tested against stand-ins, and the port check also against real Redis,
PostgreSQL and MongoDB. They haven't been measured on servers out on the internet yet.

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

In the `WAPT` folder, make a separate environment for the tests. On Windows:

```powershell
py -m venv .venv
.\.venv\Scripts\python -m pip install -e ".[dev,browser]"
.\.venv\Scripts\python -m playwright install chromium
.\.venv\Scripts\python -m pytest
```

On a Mac, use `python3 -m venv .venv` and then `./.venv/bin/python` in place of `.\.venv\Scripts\python`.

`browser` adds the tests that click through the dashboard in a real browser. Leave it out, along with the `playwright` line,
to skip those tests.

After changing a check, run `wapt benchmark`. If the numbers got better, run `wapt benchmark --update` to save them.

What changed in each version is in the [changelog](CHANGELOG.md).

To change the dashboard, use Node 22 or newer:

```powershell
cd dashboard
npm ci
npm run build
```

After changing the look of the reports, rebuild the examples. The second command refreshes the list of outdated packages:

```powershell
.\.venv\Scripts\python tools\make_examples.py
.\.venv\Scripts\python tools\update_advisories.py
```

## License

WAPT is under the [MIT license](LICENSE).

The fonts [Archivo](https://github.com/Omnibus-Type/Archivo) and
[Sometype Mono](https://github.com/googlefonts/sometype-mono) are used under the SIL Open Font License. Their license files are in
`src/wapt/web/assets/`. The GitHub mark in the footer belongs to GitHub and is only used to link to this repository.
