# WAPT

WAPT checks web apps you own for common security mistakes, shows the evidence, and explains each fix in plain
English. It's aimed at apps built quickly with AI tools, where things like a public `.env` file or a secret key in
the front-end code are easy to miss.

It's defensive only: it reads public pages, slowly, and never exploits anything. There's no AI inside. Every check is
a fixed rule, so the same app always gets the same report.

<picture>
  <source media="(prefers-color-scheme: light)" srcset="docs/images/dashboard-light.png">
  <img src="docs/images/dashboard.png" alt="The dashboard after scanning the insecure demo app: 18 problems, listed from worst to least, with the fix for the first one open">
</picture>

Sample reports are in [`examples/`](examples). Download that folder and open `index.html` in a browser.

## What it checks

| Area | Examples |
|---|---|
| Security headers | Missing Content Security Policy, HSTS, or protection against being framed |
| Exposed files | `.env`, `.git`, database backups, source maps |
| Cookies and HTTPS | Login cookies without `Secure`, `HttpOnly` or `SameSite`; HTTP that doesn't redirect to HTTPS |
| Front-end secrets | Secret keys in JavaScript, told apart from keys that are meant to be public |
| CORS | APIs that let any website read a logged-in visitor's data |
| Open database (off until you turn it on in Settings) | Supabase and Firebase tables that anyone can read. WAPT asks for names and counts, and never for what's in a table |
| Open ports (off until you turn it on in Settings) | Databases and remote logins that your server leaves open to the internet, told apart from ports that are fine. Only for a server of your own, not one that a company such as Vercel shares between sites |
| Source code | Routes with no visible login or input check; logins with no limit on attempts, unsafe cookies or telling answer times; CORS open to every website with logins; Supabase tables without row-level security; outdated packages |

Each finding has a severity, a confidence level, where it was found, the evidence, why it matters, how to fix it, and an
OWASP or CWE reference.

A check only says "Passed" if it looked at something and missed nothing. Otherwise it says "Partly checked", "Nothing to
check" or "Couldn't check", and why. None of those are passes.

Source code findings are all marked "Needs a look", because rules can't truly understand code.

## Install it

You need [Python](https://www.python.org/downloads/) 3.12 or newer and [Git](https://git-scm.com/downloads). You don't
need Node. You only do this once.

### Windows (PowerShell)

```powershell
git clone https://github.com/ztxv/WAPT.git
cd WAPT
py -m pip install --user pipx
py -m pipx install --editable ".[all]"
py -m pipx ensurepath
```

Close that window and open a new one. `wapt` now works in every new window, in any folder.

[pipx](https://pipx.pypa.io/) gives WAPT its own space, so it can't get in the way of other Python programs. Keep the
`WAPT` folder where it is, because the `wapt` command runs from it. To update later, run `git pull` in that folder. If
WAPT then says a package is missing, run `py -m pipx reinstall wapt` too.

### Mac

With [Homebrew](https://brew.sh/):

```bash
git clone https://github.com/ztxv/WAPT.git
cd WAPT
brew install pipx
pipx install --editable ".[all]"
pipx ensurepath
```

Then open a new window.

## Use it

See it work first. This starts a deliberately insecure practice app on your computer, scans it, and opens the report:

```
wapt demo --open
```

Then open the dashboard and scan your own app:

```
wapt serve --open
```

Type the address your app runs at, such as `http://localhost:3000`, and press **Start scan**.

Each problem has a **Copy prompt** button that puts everything a coding assistant needs on your clipboard. When the fix is live,
**Check again** looks at just that problem and says whether it's gone.

### Three kinds of scan

| | Looks at | At most |
|---|---|---|
| **Light** | The first page only: headers, cookies and HTTPS | 1 page, 20 requests |
| **Standard** | Every check that's on in Settings | 10 pages, 200 requests |
| **Deep** | The same, with a longer list of files that shouldn't be public | 25 pages, 500 requests |

If you turn on **Open ports** in Settings, light tries 20 ports, standard 100 and deep 1,000.

They only differ in how much they look at. None of them attacks anything. If `scope.toml` sets lower limits, those win.

In **Settings** you can turn each check on or off, and list pages WAPT must never open. `/admin` covers everything under it,
on every site. A report always names the checks that were off and the pages that were skipped, so neither looks like a pass.


### Every command

| Command | What it does |
|---|---|
| `wapt serve --open` | Open the dashboard |
| `wapt demo --open` | Scan the practice app. Add `--fixed` for the repaired version, which comes back clean |
| `wapt scan http://localhost:3000` | Scan your own app while it runs. Add `--kind light` or `--kind deep` to change how far it looks |
| `wapt source path/to/project` | Look through a project's source code |
| `wapt compare` | Show what changed since the scan before: fixed, still there, new, and not checked this time |
| `wapt history` | List past scans |
| `wapt scope` | Show which sites can be scanned |

| `wapt rules` | List every rule |
| `wapt benchmark` | Measure what WAPT catches and misses in its own sample apps |
| `wapt self-scan` | Scan WAPT's own dashboard |

Scans are saved in the `scans` folder inside `WAPT`. Open `index.html` there to see every report, even when nothing is
running. To keep a report somewhere else or send it to someone, use **Download report** on its page in the dashboard. That
file works on its own. Times are your computer's, and reports also say which time zone that is.

## How it stays safe

These rules live in the engine, so the dashboard and API can't get around them. Each one has tests.

- **Scope.** WAPT only contacts hosts listed in `scope.toml`, which ships with only `localhost`. It doesn't follow
  links or redirects anywhere else. A site added from the dashboard is saved as "not proven yet".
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
| `src/wapt/` | The engine. `client.py` is the only engine file that opens connections |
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

<img src="docs/images/phone.png" alt="One finding on a phone-sized screen" width="280">

## How accurate is it?

These numbers are measured, not claimed. WAPT's repository holds five small sample apps: React with Express, Next.js with Supabase, FastAPI, and two that check passwords with their own code, in Express and Flask. Those two are only measured on their source code. Each app has a clean version, plus copies that each have one flaw planted in them. `wapt benchmark` runs WAPT on all of them, offline, and counts what it caught.

**These are WAPT's own sample apps, so results on your app will be different, and probably worse.** WAPT and the apps were written together, and some rules were improved after seeing these results. Some flaws were planted knowing that WAPT can't find them, and they count as misses.

<!-- benchmark numbers: written by wapt benchmark --update -->
**43 of 55 planted flaws caught, 12 missed (10 of those are kinds of flaw WAPT has no rule for).**
1 false alarm on the 5 clean apps.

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

## Licenses of what's inside

The fonts [Archivo](https://github.com/Omnibus-Type/Archivo) and
[Sometype Mono](https://github.com/googlefonts/sometype-mono) are used under the SIL Open Font License. Their license files are in
`src/wapt/web/assets/`. The GitHub mark in the footer belongs to GitHub and is only used to link to this repository.
