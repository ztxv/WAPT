# Decisions

Choices made while building WAPT, with the reason for each. The newest step is at the bottom.

## Step 1: foundation

- **The engine sends its own HTTP requests with Python's standard library.** An HTTP package
  would hide redirects, DNS lookups and proxies, and those are the parts the safety rules need
  to control. All network code is in one file, `client.py`, and a test fails if any other
  engine file opens a connection.
- **The engine has two dependencies.** `dnspython` is needed because Python can't read DNS TXT
  records by itself. `certifi` gives Windows and Mac the same list of trusted certificates.
- **`localhost` and `127.0.0.1` count as different hosts.** Only `localhost` is in the shipped
  scope file, so use `http://localhost:3000` and not `http://127.0.0.1:3000`. Exact matching is
  easier to trust than a list of aliases. Wildcards aren't allowed for the same reason.
- **The scan stays on the target's port.** Being allowed to scan `localhost` shouldn't mean a link
  can lead WAPT into a different app on another port. Sites that aren't local may also use 80 and 443.
- **A site name that points to a private network address is refused**, even with a token. This means
  WAPT can't scan another machine on your home network.
- **The ownership token is only checked in DNS**, because that involves no contact with the site. A site is verified once:
  the result is saved in `.wapt/proofs.json`, and later scans accept it without looking again.
- **The scope file can lower the limits freely but can't go past fixed maximums**: 10 requests a
  second, 30 seconds, 500 requests and 25 pages.
- **WAPT follows links to at most 10 pages.** It skips links that have a query string or an
  action word such as `delete` or `logout` in the path, since some apps wrongly change data on a
  plain visit.
- **No logging in.** Checks see only what a logged-out visitor sees.
- **Masked keys keep their type prefix and last 4 characters**, such as `sk_live_****a1b2`, so you
  can tell which key to replace. Short ones and passwords are hidden completely.
- **A scan that can't reach the site is still saved**, with the status "failed" and every check
  marked "Couldn't check". A scan that is refused is not saved.

## Step 2: demo apps

- **The demo apps run over HTTPS with a throwaway certificate** made each time they start.
  Several mistakes, such as a missing HSTS header, can only be shown over HTTPS. The certificate
  lives in a temporary folder that is deleted afterwards, and nothing is added to your computer's
  trusted certificates, so a browser will warn you if you open the HTTPS address. This needs the
  `cryptography` package, which only the demo uses.
- **WAPT accepts an extra certificate only for this computer.** For every other site, an
  untrusted certificate means the scan stops with "couldn't check".
- **The fixed demo app answers every unknown address with its home page and status 200**, like many
  single-page apps. A scanner that trusts status codes would wrongly report `/.env` there.
- **The fake keys are assembled when the demo runs.** Nothing key-shaped is stored in the repo,
  so GitHub's secret scanning has nothing to block.

## Step 3: security headers

- **A header that's missing on ten pages is one finding, not ten.** The evidence lists every page.
- **A report-only policy counts as missing**, since it blocks nothing. A policy in a meta tag
  counts, but it can't stop framing, because browsers ignore that part.
- **A missing referrer policy is only "info"**, because current browsers use a safe setting anyway.
- **HSTS is left out on plain-HTTP targets**, with a note saying so, because it only works over HTTPS.

## Step 4: exposed files

- **The list is short: eight fixed addresses, plus source maps.** Each has a test for its content, and
  only the first 16 KB is read, so WAPT recognises a leaked database without downloading it.
- **`.env` findings list setting names and never their values.**
- **"Blocked" (403) counts as not exposed. A server error counts as "couldn't check".**
- **Every pattern that searches text from a scanned site has a length limit.** While testing I found that
  my first masking pattern took over a second on 5,000 characters, so a hostile page could have
  stalled the scanner. It's fixed, and a test covers it.

## Step 5: cookies and HTTPS

- **Cookies are judged by their name.** Names like `session` or `auth_token` get the full set of rules
  with "medium" confidence. Others get one "info" finding, because a color theme cookie isn't a risk.
- **Cookie values are never stored**, and neither is the expiry date, which would make two scans differ.
- **On `http://localhost` the Secure flag isn't judged and the redirect check says "Doesn't apply"**,
  since that is how apps normally run during development. The published site gets both checks.
- **A closed HTTP port passes the redirect check. A port that times out is "couldn't check".**

## Step 6: secrets in front-end code

- **Keys that are meant to be public are a note, not a finding.** That covers Stripe `pk_`, the Supabase anon
  key and a few others, so a well-built app stays quiet.
- **Supabase's two key types look the same, so WAPT reads the role inside the key.** `service_role`
  is a critical finding and `anon` is fine. This happens on your computer and nothing is sent anywhere.
- **Google keys are "low", with advice to check their limits.** The same format is used for Firebase
  (fine in public) and for paid services (not fine), and only the owner can see which.
- **Unknown random values are "medium" severity with "low" confidence**, and only when the name also
  sounds secret. Guessing from randomness alone would flood the report.
- **Scripts from other hosts aren't read**, since WAPT stays on your site. A note says so.

## Step 7: CORS

- **The test is an ordinary GET with an `Origin` header**, exactly what a browser would send. Up to 10 API
  addresses are tested, taken from the site's own code, and names that sound like actions are skipped.
- **`Access-Control-Allow-Origin: *` on ordinary pages isn't reported**, because several hosts send it for
  every static file. On an API it's "low".
- **`*` together with credentials isn't treated as a leak of logged-in data**, because browsers refuse
  that combination.

## Step 8: the API

- **There is no option to listen on another address.** It's 127.0.0.1 only, so nobody else on your
  network can reach it.
- **Requests from other sites are refused in three ways**: the `Host` header, the `Origin` header, and the
  browser's own `Sec-Fetch-Site` label. The last one also blocks other apps running on
  localhost, which browsers treat as the same "site".
- **Every request that isn't a plain read needs the session token**, not only "start a scan". The token is
  new each time WAPT starts. The dashboard gets it from `/api/session`, which other websites can't read.
- **One scan runs at a time**, so two scans can't add up to more traffic than the rate limit allows.
- **The API only passes an address to the engine.** It has no setting for the scope file, limits or
  ownership, so it can't get around them.
- **The API also serves `/plain`** (step 10), since the pages belong together and it's the fallback
  until the dashboard exists.

## Step 9: the dashboard

*Round 3 replaced the look, the typeface, the port question and the missing browser tests. See below.*

- **The look comes from road signs**, which already solve this problem: say how serious something is, in a word
  and a color, to someone in a hurry. The scan summary is laid out like a highway distance sign.
- **Overpass is the typeface.** It's free, based on US highway lettering, and bundled with the dashboard. Nothing
  loads from another website.
- **React and React DOM are the only packages in the finished dashboard.** Pages switch with a few lines of code
  instead of a router package.
- **The built dashboard is committed**, in `src/wapt/web`, so starting it needs Python only. A test
  fails if the built files fall behind the source.
- **On a local site the dashboard asks for a port**, unless the scope file gives a `url`.
- **There are no automated browser tests in the repo.** I tested the dashboard by hand in Chromium at
  desktop and phone sizes, because adding a browser test tool would be a large dependency.

## Step 10: plain view

- **If WAPT stops, results already on screen stay readable** under a message that says how to restart it and which
  folder holds the saved reports. The page recovers by itself once WAPT is back.

## Step 11: WAPT scans itself

- **I left the security headers off the API in step 8 on purpose**, so that this scan would be a real test.
  WAPT found four problems: no Content Security Policy, no frame protection, no `nosniff`, and
  no referrer policy. All four are fixed. The before and after reports are in `examples/`.
- **Self-scan starts the dashboard with an empty results folder**, so saved scans can't change the outcome.
- **Saved reports are served with a slightly looser style rule than the dashboard**, because their styles are inside
  the page. Scripts are blocked completely there.

## Step 12: source code mode

- **Everything it reports has low confidence and is labeled "Needs a look".** It matches words. It doesn't
  understand code, so it can be wrong in both directions.
- **It only reads files.** It never runs the project's code and never uses the network. It skips tests, built
  files, installed packages and links to other folders.
- **It only runs from the command line** (`wapt source <folder>`). If the API accepted a folder, a web
  page might find a way to make it read any file on your computer. Results do show up in the dashboard.
- **Routes it knows:** Next.js, Express, Fastify, Hono, Flask and FastAPI. Other frameworks get "Doesn't apply",
  with a note naming the ones it knows.
- **Routes with public-sounding names** (login, health, webhook and so on) aren't reported, and the report lists them.
- **If Next.js middleware mentions logins, the login check is skipped with a note**, because WAPT can't tell which
  routes the middleware covers. It isn't shown as a pass.
- **Row-level security is only checked in Supabase projects**, where browsers can reach the database directly.
  A Supabase project with no SQL files gets "Couldn't check".
- **Outdated packages are compared with a list that ships with WAPT**, so results don't change from one day to the
  next and your package list isn't sent anywhere. The list has high and critical problems for 69 common
  packages, from [OSV](https://osv.dev), dated 2026-12-23. It gets old: `python tools/update_advisories.py` downloads
  a new one. `npm audit` and `pip-audit` cover far more.
- **It reads** `package-lock.json`, `package.json`, `requirements.txt`, `uv.lock` and `poetry.lock`. Yarn, pnpm
  and Bun lock files are named in the report as not read.
- **Testing with deliberately strange files found slow spots**: two search patterns, and the report loading
  every rule again for each finding. All are fixed, and a timing test guards against them.

## Wrapping up

- **I added a GitHub workflow you didn't ask for**, `.github/workflows/tests.yml`. It runs the tests on Windows, Mac and
  Linux, because I built this on Linux and had no other way to test the rest. It only runs on pull requests or by
  hand, since private repos have limited free minutes. Delete the file if you don't want it.
- **The examples come from the demo apps, WAPT's own dashboard and a made-up project.** No website on the internet
  was scanned.
- **GitGuardian, which is connected to your GitHub, flagged five "secrets" in the pull request.** All five are invented
  test values and none has ever worked. They're now put together at run time, like the demo's other fake keys. The old
  commits still contain them, so the alert stays until you mark it as a false positive in GitGuardian. I didn't
  rewrite the history or dismiss the alert, because that's your call.

## Round 2: the benchmark came first

- **I built the benchmark before fixing anything**, so there is an honest "before" number. The round 1 scanner caught 22
  of the 46 planted flaws and raised 20 false alarms on clean apps.
- **The sample apps are real apps.** I installed, built and ran all three. `tools/record_benchmark.py` saves what they send,
  and the benchmark replays that through a small local server. So it needs no Node, works offline, and always gives the
  same numbers. The scans go through the normal engine with the normal safety rules.
- **A flaw only counts as caught if the right rule reports something new.** A rule that also complains about the clean app
  gets no credit for that complaint. A source code rule also has to point at the right file.
- **I corrected the benchmark twice before saving the first numbers.** The recorder cut off source maps and looked for them
  under the wrong name, and my clean Express app allowed two package versions with known holes. WAPT was right both times.
- **The Express app calls its API the way TabSplit does**, with a template string, because that is what fooled WAPT.
- **Keys in the sample apps are placeholders** such as `{{OPENAI}}`, filled in while the benchmark runs, so no key-shaped
  text is stored in the repository.

## Round 2: honest statuses

- **"Passed" has to be earned.** Each check now lists what it looked at. With an empty list it can't pass. There are two new
  statuses: "Nothing to check" and "Partly checked".
- **A check that found problems can be partial too.** It shows "Problems found, partly checked".
- **"Clear" is strict.** It needs a finished scan with no findings, where every check passed or doesn't apply. Everything
  else without findings shows "Partly checked". Most local apps will show that, because WAPT doesn't log in and some
  settings only work over HTTPS. That is less pleasant to look at, and true.
- **Every check had the same mistake somewhere.** Security headers passed without checking HSTS, or with pages left out by
  the page limit. Cookies passed when only a harmless cookie was seen. Secrets passed with scripts on other hosts unread.
  Source code mode said "Doesn't apply" when it hadn't recognised any routes, and compared only the packages it knows.
- **"Exposed files" can still pass**, because trying a short list of names is its whole job. It now says how many names it
  tried and that others wouldn't be noticed.
- **The results format is now version 2.0.** Scans saved in round 1 still open. WAPT corrects the statuses it recognises in
  them and never calls them clear.

## Round 2: finding API addresses

- **WAPT now joins addresses from their pieces**: template strings, a base address plus a path, small helper functions such
  as TabSplit's, and axios clients with a base address. It reads the code as text and never runs it.
- **If only the start is known, it tests the start** and says so ("Partly checked"). Error answers count, because servers
  often add these headers to a 401 or 404 as well. The evidence shows the status.
- **More words count as actions here than in page links.** `/start` is a harmless page but might be a dangerous address for
  code to call. WAPT lists the addresses it left out. If they are all it found, it tests where that API starts (`/api`).
- **An address that answers with a web page proves nothing about an API**, because many hosts send the app's own page, with
  an open CORS header, for every address.
- **Addresses on other hosts are named, not tested.** They aren't in the scope of that scan.
- **Known limits:** if the build tool puts the helper and its callers in different files, WAPT usually only finds the start
  of the address. Code that is only sent to logged-in visitors isn't seen at all.

## Round 2: following helper functions

- **WAPT now follows the project's own functions**, up to four deep and across files: imports, re-exports, `require`,
  shortcuts such as `@/lib`, and Python modules.
- **A function the project wrote is judged by what it does, never by its name.** A helper called `parse` that returns its
  input unchecked doesn't count, and neither does a `requireUser` that lets everyone through. Only functions from packages
  are judged by name, because their code isn't read.
- **The value itself has to reach the check.** Running a schema on some other value doesn't count.
- **Login checks are found where the router is added**, such as `app.use("/api/groups", requireUser, groups)`, and route
  names now show the whole address.
- **Middleware has to be able to turn people away.** Code that only notes who the visitor is doesn't protect a route. That
  also means `clerkMiddleware()` on its own no longer counts, because Clerk protects nothing until it's told to.
- **This is still not a real parser.** It reads text, brackets and names. I chose that over adding a parser for each language
  to keep the number of packages small. I ran it on about 5,000 files of other people's code. Nothing crashed, and
  that led to two small fixes.
- **One false alarm stays in the benchmark.** The FastAPI app lets anyone browse the gear on purpose, and WAPT can't know that.

## Round 2: four new source code rules

- **Each rule is a check of its own** (login limits, login cookies, login timing, CORS), so each can say "Nothing to check".
  A project whose logins are handled by Supabase gets that, and not "Passed".
- **A login is found by what it does:** it compares a password with a stored hash. Its address or name isn't enough. Changing
  a password also does that, so routes that already need a login are left out.
- **A limiter called `rateLimiter` that does nothing doesn't count**, for the same reason as in the part above. A limit
  outside the code, such as at Cloudflare, can't be seen. The rule text says so.
- **Settings that a framework turns on by itself count.** Starlette uses `SameSite=Lax` and express-session uses `HttpOnly`
  unless told otherwise, so WAPT doesn't call those missing.
- **Cookie settings that come from a package or a function argument are "partly checked"**, not a finding.
- **The timing rule is low severity.** It reveals who has an account, but doesn't open one. The CORS rule is high, like the
  same finding from a live scan.
- **The benchmark flaws for these rules were written before the rules.** They were still written by the same author, so
  expect a lower score on real apps.
- I raised the rules version to 2, because two older rules changed what they look for.

## Round 2: comparing two scans

- **"Fixed" has to be earned, like "Passed".** The newer scan must have looked at the same place again. Otherwise it's "not
  checked this time", with the reason.
- **A cookie or API address that didn't show up again isn't called fixed**, because it may just not have been sent. A key,
  file or route that is gone does count as fixed, if that check read everything it was supposed to.
- **Two findings are the same if they have the same rule and are about the same thing.** Line numbers don't matter, and
  neither does the code that build tools put in file names, such as `index-Ab12Cd34.js`.
- **New findings say so if the older scan never looked there**, because then they may not be new.
- **Moving from HTTP to HTTPS keeps a site the same site.** On localhost, every port is another app.
- **Scans saved by round 1 can't be compared.** They didn't record what each check looked at, so WAPT says to scan again.
- **Without ids, `compare` takes the latest scan and the one before it of the same site**, leaving out scans that failed.
- **Checks can now list what they couldn't decide** (`undecided`), for example routes that a middleware file may protect.
  Without that, adding such a file would have made old findings look fixed.
- The comparison has its own format, version 1.0, described next to the results format.

## Round 2: how the benchmark numbers changed

| | Caught, out of 46 | False alarms |
| --- | --- | --- |
| Round 1 scanner | 22 | 20 |
| Honest statuses and API addresses | 23 | 20 |
| Following helper functions | 28 | 1 |
| Four new source code rules | 34 | 1 |

- **I also tried four small samples in styles the benchmark doesn't have:** controllers and services as classes, Auth.js,
  Flask blueprints and Hono. They showed four mistakes that the benchmark had hidden. Those are fixed, and each has a
  test in `tests/test_source_styles.py`. I wrote these samples too, so a real app will still show new ones.
- **The dashboard refused to open new results until I looked at it in a browser**, because it only knew format 1. A test
  now fails if the two get out of step.

## Round 3: the look

- **The mockup decides.** Where it and an older choice disagreed, the mockup won. The road-sign look and Overpass are gone.
- **`src/wapt/theme.css` is the one theme file.** The dashboard, the saved reports and the plain pages all use it. Tests fail if
  a color, font, spacing step or speed shows up anywhere else, or if a text color is too weak to read (4.5 to 1, both modes).
  The tab icon is the one exception, because an icon can't read the file. A test keeps its two colors the same.
- **The eye is drawn on a canvas in the dashboard and as an SVG in reports.** Reports can't run scripts, so Python draws the
  same dots. The number in it is drawn as shapes, so it looks right without the font.
- **Reports don't carry the font.** Their security policy blocks fonts, and I didn't loosen it. They use Archivo if the
  computer has it, and otherwise the computer's own plain font. (Changed later: see "One app".)
- **An iris with nothing in it is plain gray**, not green, and not the gray of "Info".
- **The eye takes 1.3 seconds to open on finished results, as in the mockup.** That is longer than half a second, but nothing
  waits for it. During a scan it opens step by step, as checks finish.
- **On a very wide screen the page gets wider and the checks get their own column**, so a 49-inch monitor isn't mostly
  empty. Lines of text stay short enough to read.
- **The GitHub mark is the unmodified one from GitHub's own icon set, Octicons**, in one color, next to the words "View on
  GitHub". I couldn't open GitHub's brand page to read its rules, so please compare it with
  <https://brand.github.com/foundations/logo> once.

## Round 3: getting around

- **The back button undoes one thing at a time**: an open finding, then a filter, then the screen. Moving from one finding to
  the next replaces the step, so ten opened findings don't mean ten presses.
- **Filters and the open finding are part of the address**, so reloading the page keeps them.
- **Reports link to `../index.html`.** WAPT answers at that same address, so one link works in both places. Older reports are
  written again with the link the next time WAPT saves a scan.
- **The top three fixes are only in the saved report.** In the dashboard the list already starts with the worst.

## Round 3: kinds of scan

- **A kind is a list of checks and limits, kept in `kinds.py`.** The API can only name one, not change its limits.
- **The lowest limit wins**: the kind's, the scope file's or WAPT's fixed maximum. The limits in the scope file that comes with
  WAPT are now commented out, because 200 requests there would have cut every deep scan short.
- **A light scan leaves checks out completely.** They don't show up as "couldn't check". A comparison with a bigger scan calls
  them "not checked this time".
- **The longer list of files is only for deep scans**, so a file from it that is missing in a standard scan isn't called fixed.

## Round 3: adding a site from the dashboard

- **This changes a round 1 rule.** The dashboard may now write to the scope file, but only to add a site as "not proven yet", or
  to remove one that it added itself. Sites and settings written by hand are never changed.
- **Being in the scope file gives a site nothing.** It must also be in the list of verified sites, `.wapt/proofs.json`, or pass
  the DNS check. That list is a plain file, so it stops mistakes, not somebody who can already edit files on this computer.
- **Private addresses and one-word names are refused before anything is saved.** A public name that points into a private network is
  still refused by the engine when it scans, as before.

## Round 3: past scans

- **Delete moves a scan to a `.deleted` folder for ten seconds**, so Undo can bring back exactly the same files. After that, or when WAPT
  starts again, it's gone for good.
- **Delete only accepts a scan's exact id, and only a real folder directly inside the scans folder.** Links are refused, and
  files that WAPT didn't make are left alone.
- **When WAPT has gained rules since the last scan**, the page says a "new" problem may have been there all along.

## Round 3: starting and testing

- **pipx installs the `wapt` command.** It works in any window, doesn't need PowerShell's script setting changed, and
  keeps WAPT apart from other programs.
- **WAPT finds its own folder**: the current folder if it has a `scope.toml`, then the folder in `WAPT_HOME`, then the folder it was
  installed from, then `WAPT` in your user folder.
- **Messages show the command that works on that computer.** If `wapt` isn't available in new windows yet, they show the
  full path to Python instead.
- **The browser tests use Playwright, as a separate extra.** The normal install doesn't include it. They only talk to this
  computer, and fail if a page asks another website for anything.
- **The comparison has its own format, now 1.1.** The results format is 2.1, because each result now says which kind it is.

## Fixes after round 3: how the benchmark numbers changed

I added two sample apps with TabSplit's code styles and wrote their expected answers before changing the scanner. That makes 55
planted flaws instead of 46, so the first two rows are the same scanner measured with the old and the new benchmark.

| | Caught | False alarms |
| --- | --- | --- |
| Round 3 scanner, old benchmark (3 apps) | 34 of 46 | 1 |
| Round 3 scanner, new benchmark (5 apps) | 35 of 55 | 9 |
| With these fixes, new benchmark | 43 of 55 | 1 |

- **Both new apps were really run**, clean and with each flaw. The safe login takes equally long for a known and an unknown email, the
  unsafe one answers several times faster, and the unsafe checks really do let strangers in.
- **They have no recordings**, so only the source code rules are measured on them.
- **The false alarm that's left is the old one**: the FastAPI app lets anyone browse the gear on purpose. Two of the 12 misses
  are kinds of flaw WAPT has a rule for, both about a database file that it doesn't guess the name of.

## Fixes after round 3: the dashboard

- **Pages are checked again every time you open them.** The dashboard page, `/plain`, the reports and `theme.js` are sent with
  `Cache-Control: no-cache`, so the browser asks whether they changed. Files with a hash in their name are kept for a year,
  because a new build gives them a new name.
- **A browser that still holds the round 3 page may need one more hard refresh.** WAPT can't reach a page that the browser
  doesn't ask for.
- **A press ends the running change, and its click is passed on** to what is under the pointer. It keeps its keys, so Ctrl still
  opens a new tab. A middle click during a change is passed on as a Ctrl click, because browsers ignore middle clicks that
  come from code.
- **Clicking away from a screen that is still loading** was lost for a different reason, and works now too.
- **Light or dark is saved before the animation starts.** When you click quickly, the last choice wins.

## Fixes after round 3: logins and stored checks

- **A password check of your own is recognized by its two parts:** a hash made from the password, and a comparison of that hash
  with another value. One part alone isn't a login: signing up makes a hash too, and checking a signature compares too.
- **Fast hashes such as SHA-256 only count when something named like a password goes in.** They get the limit rule but not
  the timing rule, because skipping a fast hash saves too little time to measure.
- **"Couldn't tell" instead of "there isn't one".** A route such as `POST /login` without a password check that WAPT can
  find is now "partly checked", and is named. If a service such as Supabase or Clerk does the login, it still says there is nothing
  to look at.
- **A check stored in a variable is followed to what it does**, so `const signedIn = requireUser(db)` counts if `requireUser` can
  turn people away. A stored check that stops nobody, or that a route doesn't use, is still reported.
- **The nearest variable with a name counts**, so two functions can both use the name `signedIn` for different things.
- I raised the rules version to 4, because two rules changed what they look for.

## One app

- **The dashboard is the app, a report is a file, and `/plain` is the backup.** Nothing in the dashboard links to the other two any
  more. Only the line that shows when JavaScript is off still links to `/plain`.
- **"Download report" sits where "Open the saved report" was**, as underlined text, so the dashboard looks the same. If the
  download fails, a message says why and the page stays.
- **A downloaded report is made fresh from the saved result, without the way back.** The copy in the folder is the same page with a
  "Past scans" link.
- **The date in the file's name is the scan's date on this computer's clock**, so it matches the time in the report. Letters such as
  "é" are kept, because they're safe on both Windows and Mac. Everything else unusual becomes a space.
- **Reports, the folder's list and `/plain` have only the logo in their header.** The dashboard's links wouldn't work in a file.
  The way back is above the site's name, exactly where the dashboard has it. A test
  compares the two at four screen sizes.
- **`/plain` serves the same report files as the folder.** Their link leads to `/reports/index.html`, which now goes to `/plain`. That
  also keeps links from older reports and bookmarks working.
- **Older reports are written again in the new look** the next time WAPT starts or saves a scan. It already did that after earlier
  changes, and leaving them would have mixed two headers in one folder. Only `report.html` changes, never `result.json`. If a result
  can't be read, its old report stays as it is.
- **Reports and lists use one way of writing times: `Dec 24, 2026, 11:57 PM`.** That is what the dashboard shows in a browser set to
  American English. In another language the dashboard follows the browser, and reports don't.
- **The time zone is written as `UTC-5`**, not as a name, because Windows and Mac have different names for the same zone. The lists don't
  show it.
- **A report shows the time zone of the computer that wrote it.** The examples in this repo are written in UTC.
- **Scan ids still start with the date and time in UTC.** They are names of folders, and changing them would break old links.
  `wapt history` and `wapt compare` now show the local time next to them.
- **Archivo makes a report 47 KB bigger.** The policy gained `font-src data:` and nothing else. Addresses and code still use the
  computer's own fixed-width font, because only Archivo was asked for. Adding Sometype Mono would take 22 KB more.
- **The dashboard and the reports share one font file**, `src/wapt/archivo.woff2`, like they share `theme.css`.
- **A screen always opens at its top now.** If you were still scrolling when you clicked, the next screen could open partway down,
  with its header out of sight. The new test found that.

## Not finished or not tested

No step was skipped. These parts have limits you should know about:

- **Mac has only been tested by GitHub's automatic tests**, not by hand.
- **Scanning a real site online hasn't been tried**, because I was told not to scan any. The ownership token, DNS lookup
  and address checks are tested with stand-ins only. Try your own site carefully the first time.
- **The dashboard has only been looked at in Chromium.** Firefox and Safari haven't been tried. A browser without View
  Transitions changes screens without the fades and the gliding name.
- **The install steps for Windows were followed on Linux**, with pipx and Python 3.14, because I have no Windows computer.
  The tests do run on Windows, on GitHub.
- **GitHub's own page of logo rules couldn't be opened from where I worked.** See "Round 3: the look" for what I did instead.
- **TabSplit itself was scanned after round 3.** The two `/me` false alarms are gone, and both login problems are found.
- **Source code mode was tried on small sample projects**, not on a large real app. Expect some false alarms and some
  misses.
- **The older version of this tool wasn't used.** Nothing here is based on it.

## Round 4: choosing what a scan does

- **Pages to skip are enforced where requests are approved**, not only in the crawler. Every check, redirect and script goes
  through the same rule. Other spellings of an address, such as `//Admin` or `/%61dmin`, count as the same page.
- **A skipped page is a gap in the checks it affects**, so those say "partly checked". The scan itself still counts as complete.
- **A check that is off is named in the report** (`scan.turned_off`). It would otherwise look like something WAPT had checked.
- **One scan keeps the settings it started with**, even if somebody changes them while it runs.
- **Outside lookups are off until somebody turns them on**, because they tell other companies which site you look after.

## Round 4: about the site

- **Site info is never a finding.** Knowing that a site runs WordPress isn't a problem, so it has no severity and can't make a scan fail.
- **"Probably" is for every clue that could be copied or left over**, such as a header, a cookie or a folder name. It's only certain
  if the address belongs to one company, or the software names itself.
- **`outside.py` is the second file that may open a connection.** It can't reach the scanned site: only three named services, over
  HTTPS. `client.py` is still the only way to a site.
- **An address that a hosting company gave out isn't looked up.** `my-app.vercel.app` has no registration of its own, and asking about
  `vercel.app` would describe somebody else.
- **Shodan isn't asked about shared machines**, and its list of possible vulnerabilities is left out. It guesses those from version
  numbers, so many would be wrong.

## Round 4: fixing and checking again

- **The prompt marks the evidence as data.** Part of it was written by the scanned site, and a coding assistant could mistake it for
  instructions. It never holds a full key, because evidence is masked before it's saved.
- **"Check again" runs only the check the problem came from**, and saves nothing, so past scans and comparisons stay clean.
- **"Fixed" has the same strict meaning as in a comparison**: the same place was looked at again and the problem was gone. Anything else
  is "can't tell", with the reason. If the same check now finds something new, the answer says so.

## Round 4: open databases

- **The check is off until somebody turns it on**, because it talks to a second company's server: the Supabase or Firebase project named in
  the site's own code. The site itself still has to be allowed and verified first.
- **No row is ever asked for.** Supabase gets `HEAD` requests, whose answers have no body, and gives a count in a header. Firebase gets
  `shallow=true`, or a request that names a field nobody has. `databases.py` lists every allowed question, and `authorization.py`
  refuses the rest, so a mistake in the check can't read data.
- **Names inside Firebase aren't shown** unless they are in the site's code or are a usual word such as `users`, because people's names
  and ids are often used there.
- **Only a public key is used**, and a key that names its project is only sent to that project. A secret key in the code is reported by
  another check and never tried.
- **Critical needs a private column with something in it.** A table that only has a private-sounding name is marked "Needs a look", and other
  open tables are Info, because many tables are meant to be public.
- **WAPT never tries to add, change or delete a row**, so it can't say if strangers could.
- **Tested against stand-ins that follow the two companies' documentation**, not against a real Supabase or Firebase project.

## Round 4: open ports

- **The check is off until somebody turns it on.** A DNS record proves that a domain is yours, not the machine behind it.
- **Servers that a company runs for many sites are skipped**: Vercel, Netlify, Cloudflare and the like, and the well-known shared hosts.
  Their open ports aren't the owner's to fix, and trying them isn't the owner's to allow. If WAPT can't look the host up at all, it
  skips the check too. If it looked and couldn't tell, it goes ahead and says so.
- **This computer is skipped**, because its other ports belong to its owner's other programs and aren't open to the internet.
- **A port's number never decides the severity.** A database counts only if it answers in its own language. It's Critical if it let WAPT
  in without a password, and Medium if it asked for a login. A port that says nothing is Info and marked "Needs a look".
- **WAPT never tries a password.** `ports.py` holds every greeting it may send, and `authorization.py` refuses anything else.
- **If ten or more ports and over a quarter of those tried are open, none are judged**, because that's a firewall answering for all of them.
- **If the site stops answering during the check, nothing is judged**, because closed ports would then prove nothing.
- **The 1,000 ports are WAPT's own list**, not Nmap's: the 100 that web apps and their tools use, then the ranges around them. Nmap's
  list has its own license, and it leaves out ports such as Redis, MongoDB and Docker.
- **Opening a port is five times faster than a page request**, so a deep scan's ports take about 40 seconds at the normal speed.
- **Tested against real Redis 7, PostgreSQL 17 and MongoDB 8**, with and without a password, in Docker on one PC. That showed that Redis
  in protected mode speaks before it's asked, which the stand-in had wrong. The other services were only tested against stand-ins, and
  the check hasn't run over the internet yet.
