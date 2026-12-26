# The results file

Every scan writes `scans/<scan id>/result.json`. The dashboard, the HTML report and the
`history` command all read this one format, so it is versioned and written down here. The
machine-readable version is [`results.schema.json`](results.schema.json), and the test suite
checks real scan results against it.

**Current version: 2.2**

2.2 added `scan.turned_off` and `site_info`.

2.1 added `scan.kind`. Results saved before that count as `standard`.

- A new optional idea that old readers can ignore raises the second number (1.1).
- A removed, renamed or re-typed field raises the first number (2.0). WAPT refuses to open a
  result whose first number it doesn't know.
- WAPT still opens results saved as version 1. That version said `passed` even when a check saw nothing, so
  WAPT corrects the statuses it can recognise and never calls those scans clear.

## Top level

| Field | Meaning |
| --- | --- |
| `format` | Always `"wapt-result"` |
| `format_version` | The version of this format |
| `tool` | `name`, `version`, and `rules_version`, which says which edition of the rules was used |
| `scan` | What was scanned and how it went |
| `summary` | Counts, and which findings to fix first |
| `checks` | One entry per check, including the ones that passed |
| `findings` | Every problem found, in a fixed order |
| `coverage` | Which pages and scripts were looked at, and how many requests were sent. In `source` mode, `pages` lists files and nothing is sent |
| `site_info` | What WAPT knows about the site besides its problems. Not there for source code or a failed scan |

## `scan`

| Field | Meaning |
| --- | --- |
| `id` | `YYYYMMDD-HHMMSS-` plus six random hex digits. Also the folder name |
| `mode` | `web` for a running site, `source` for a project folder |
| `kind` | `light`, `standard` or `deep`. `null` for a project folder |
| `target` | The address or folder, without any query string |
| `status` | `complete`: every check finished. `incomplete`: something couldn't be checked. `failed`: the target couldn't be read at all |
| `error` | Why the scan failed, or `null` |
| `turned_off` | The titles of checks that this kind of scan has but that were turned off in Settings. Only for running sites |
| `started_at`, `finished_at` | UTC times |

## `summary`

- `total`: number of findings.
- `by_severity`: how many are `critical`, `high`, `medium`, `low` and `info`.
- `top_fixes`: up to three finding ids, most important first, each from a different rule.
- `clear`: `true` only if nothing was found, the scan is `complete`, and every check is `passed` or `not_applicable`.

## `checks[]`

- `id`, `title`: which check it is.
- `status`: one of the words below.
- `problems`: what went wrong while checking, such as a page that didn't answer.
- `gaps`: parts of the check's job that it had no way to cover, such as cookies that are set after logging in.
- `notes`: helpful extra information, such as keys that are meant to be public.
- `looked_at`: what the check judged: page addresses, cookie names, tables, routes or packages.
- `undecided`: the part of `looked_at` that it couldn't judge, such as a route that a middleware file may protect.

| Status | Meaning |
| --- | --- |
| `passed` | It looked at something, missed nothing and found no problems |
| `findings` | It found problems. If `problems` or `gaps` isn't empty, there may be more |
| `partly_checked` | It found no problems, but couldn't cover its whole job |
| `nothing_to_check` | It had nothing to look at. **This is not a pass** |
| `could_not_check` | Something went wrong, so it couldn't look at anything |
| `not_applicable` | It doesn't make sense for this target |

## `findings[]`

| Field | Meaning |
| --- | --- |
| `id` | The rule id plus 8 hex digits. The same problem in the same place keeps the same id |
| `rule_id` | The rule that triggered, such as `HEADERS-001` |
| `check` | The `id` of the check it came from |
| `title`, `what`, `why`, `fix` | Plain-English text from the rules files. The title can end with which key or cookie it is |
| `severity`, `confidence` | From the rules files, explained in `src/wapt/rules/guide.toml` |
| `location` | The address or file where it was found |
| `about` | Which key, cookie, route or table it is, without line numbers, so that two scans can be compared. Empty if the rule is reported once for the whole site |
| `places` | Everywhere the problem was seen, in the same words as `looked_at` |
| `evidence` | A list of `label` and `value` pairs. Keys and passwords are already masked |
| `references` | Matching OWASP or CWE entries, each with `id`, `title` and `url` |

## `site_info`

None of this is a finding. `hosted_by` and each entry of `built_with` have a `name`, a `why`, and `sure`. If `sure` is `false` it's a
guess, and has to be shown as one.

- `hosted_by`: the company that runs the server, or `null` if nothing gave it away.
- `built_with`: the software that was recognised.
- `dns`: the site's DNS records, each with `type`, `name` and `value`.
- `outside`: `null` unless outside lookups were on. Otherwise:
  - `domain`: `name`, `registrar`, `registered` and `expires`, from rdap.org. `null` if it isn't known.
  - `subdomains`: names that ever got a certificate, from crt.sh.
  - `seen_ports`: ports that **Shodan** saw open at some point. WAPT hasn't confirmed them.
  - `notes`: what wasn't asked or didn't answer.

## Promises

1. **Repeatable.** Two scans of an unchanged app are identical except for `scan.id`,
   `scan.started_at` and `scan.finished_at`. `site_info` can also differ, because DNS and the outside services can.
2. **Fixed order.** Findings sort by severity, then confidence, rule id, location and finding id.
3. **Masked.** No key or password appears in full.
4. **Untrusted.** `location`, `evidence`, `target`, `coverage`, `problems`, `gaps`,
   `notes`, `about`, `places`, `looked_at` and everything in `site_info` can hold text
   written by the scanned site. Anything that displays them must escape them.

## Comparing two scans

`wapt compare --json`, `GET /api/compare` and `GET /api/scans/<scan id>/changes` give a comparison in its own format. The machine-readable
version is [`comparison.schema.json`](comparison.schema.json). **Current version: 1.1**

| Field | Meaning |
| --- | --- |
| `format`, `format_version` | `"wapt-comparison"` and the version of this format |
| `older`, `newer` | The `scan` part of each result |
| `summary` | How many findings are in each group below |
| `notes` | Anything that makes the comparison less exact, such as different rules |
| `fixed` | It's gone, and the newer scan looked at the same place again |
| `still_there` | Both scans have it. The text comes from the newer scan |
| `new` | Only the newer scan has it. `reason` is filled in if the older scan didn't look there |
| `not_checked` | It's missing from the newer scan, but that scan didn't look there again. `reason` says why. **This is not a fix** |

Each group is a list of findings as described above, plus `reason`, which is text or `null`. Two findings are the same
if they have the same `id`, or the same `rule_id` and `about`.
