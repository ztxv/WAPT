import { SEVERITIES, type Check, type Result, type ScanInfo, type Severity, type Status } from "./types";

export const capital = (text: string) => text.charAt(0).toUpperCase() + text.slice(1);
export const count = (n: number, noun: string) => `${n} ${noun}${n === 1 ? "" : "s"}`;

const dateFormat = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" });
export const when = (time: string) => dateFormat.format(new Date(time));

export const pathOf = (location: string) => location.replace(/^https?:\/\/[^/]+/, "") || location;
export const isThisComputer = (target: string) => /^https?:\/\/localhost(?=[:/]|$)/.test(target);

export const kindOf = (scan: ScanInfo) => (scan.mode === "source" ? "Source code" : `${capital(scan.kind ?? "standard")} scan`);
/** Source code findings are things to look at, because WAPT can't see how the code is really used. */
export const found = (mode: ScanInfo["mode"], n: number) =>
  mode === "source" ? `${count(n, "thing")} to look at` : count(n, "problem");

const WORDS: Record<Status, string> = {
  passed: "Passed",
  findings: "Problems found",
  partly_checked: "Partly checked",
  nothing_to_check: "Nothing to check",
  could_not_check: "Couldn't check",
  not_applicable: "Doesn't apply",
};

/** Says so if a check that found problems also missed something. */
export const statusWords = (check: Check) =>
  WORDS[check.status] +
  (check.status === "findings" && check.gaps.length + check.problems.length > 0 ? ", partly checked" : "");

/** Checks that didn't do their whole job. Those are not passes, so the page has to say so. */
export const unsure = (checks: Check[]) =>
  checks.filter((check) => statusWords(check).toLowerCase().includes("partly") || /couldn't|nothing/i.test(statusWords(check)));

/** One sentence that says how the scan went, when there's nothing to list. */
export function verdict({ scan, summary, checks }: Result): string {
  if (scan.status === "failed") return "This site couldn't be checked, so there are no results. This is not a pass.";
  if (summary.clear && scan.turned_off?.length)
    return `No problems found by the checks that ran. ${count(scan.turned_off.length, "check")} turned off in Settings.`;
  if (summary.clear) return "No problems found, and every check that applies did its whole job.";
  const some = unsure(checks).length;
  return `No problems found in what WAPT could check, but ${some} of its ${checks.length} checks saw only part of what they look for, or nothing at all.`;
}

export const noFindings = () => Object.fromEntries(SEVERITIES.map((name) => [name, 0])) as Record<Severity, number>;

export function bySeverity(findings: { severity: Severity }[]) {
  const counts = noFindings();
  for (const { severity } of findings) counts[severity]++;
  return counts;
}
