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
- **The ownership token is checked in DNS first**, because that involves no contact with the site.
  If it isn't there, the token file is the only thing requested until it's proved.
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
- **It only runs from the command line** (`python -m wapt source <folder>`). If the API accepted a folder, a web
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

## Not finished or not tested

No step was skipped. These parts have limits you should know about:

- **Mac hasn't been tested.** GitHub had no free Mac machine in round 1, so that job never started. Check the latest
  "Tests" run in the Actions tab to see whether it has run since.
- **Scanning a real site online hasn't been tried**, because I was told not to scan any. The ownership token, DNS lookup
  and address checks are tested with stand-ins only. Try your own site carefully the first time.
- **The dashboard has only been looked at in Chromium.** Firefox and Safari haven't been tried.
- **Dashboard behavior has no automated browser tests.** I checked it by hand. The API behind it does have tests.
- **TabSplit itself wasn't scanned in round 2**, because I don't have its code. I rebuilt the parts you described as tests.
- **Source code mode was tried on small sample projects**, not on a large real app. Expect some false alarms and some
  misses.
- **Comparing scans isn't in the dashboard yet.** That is planned for the next round.
- **The older version of this tool wasn't used.** Nothing here is based on it.
