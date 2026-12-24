# The results file

Every scan writes `scans/<scan id>/result.json`. The dashboard, the HTML report and the
`history` command all read this one format, so it is versioned and written down here. The
machine-readable version is [`results.schema.json`](results.schema.json), and the test suite
checks real scan results against it.

**Current version: 1.0**

- A new optional idea that old readers can ignore raises the second number (1.1).
- A removed, renamed or re-typed field raises the first number (2.0). WAPT refuses to open a
  result whose first number it doesn't know.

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

## `scan`

| Field | Meaning |
| --- | --- |
| `id` | `YYYYMMDD-HHMMSS-` plus six random hex digits. Also the folder name |
| `mode` | `web` for a running site, `source` for a project folder |
| `target` | The address or folder, without any query string |
| `status` | `complete`: every check finished. `incomplete`: something couldn't be checked. `failed`: the target couldn't be read at all |
| `error` | Why the scan failed, or `null` |
| `started_at`, `finished_at` | UTC times |

## `summary`

- `total`: number of findings.
- `by_severity`: how many are `critical`, `high`, `medium`, `low` and `info`.
- `top_fixes`: up to three finding ids, most important first, each from a different rule.

## `checks[]`

- `id`, `title`: which check it is.
- `status`: `passed`, `findings`, `could_not_check` or `not_applicable`.
- `problems`: what couldn't be checked and why. **If this isn't empty, the check didn't fully
  run**, even when it also has findings. It is never shown as a pass.
- `notes`: helpful extra information, such as keys that are meant to be public.

## `findings[]`

| Field | Meaning |
| --- | --- |
| `id` | The rule id plus 8 hex digits. The same problem in the same place keeps the same id |
| `rule_id` | The rule that triggered, such as `HEADERS-001` |
| `check` | The `id` of the check it came from |
| `title`, `what`, `why`, `fix` | Plain-English text from the rules files. The title can end with which key or cookie it is |
| `severity`, `confidence` | From the rules files, explained in `src/wapt/rules/guide.toml` |
| `location` | The address or file where it was found |
| `evidence` | A list of `label` and `value` pairs. Keys and passwords are already masked |
| `references` | Matching OWASP or CWE entries, each with `id`, `title` and `url` |

## Promises

1. **Repeatable.** Two scans of an unchanged app are identical except for `scan.id`,
   `scan.started_at` and `scan.finished_at`.
2. **Fixed order.** Findings sort by severity, then confidence, rule id, location and finding id.
3. **Masked.** No key or password appears in full.
4. **Untrusted.** `location`, `evidence`, `target`, `coverage`, `problems` and `notes` can hold text
   written by the scanned site. Anything that displays them must escape them.
