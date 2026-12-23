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
