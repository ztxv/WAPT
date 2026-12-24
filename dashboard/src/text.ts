import { SEVERITIES, type PastScan, type Result, type Severity } from "./types";

export const capital = (text: string) => text.charAt(0).toUpperCase() + text.slice(1);
export const count = (n: number, noun: string) => `${n} ${noun}${n === 1 ? "" : "s"}`;

const dateFormat = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" });
export const when = (time: string) => dateFormat.format(new Date(time));

/** Shorten an address to its host and path, which is all that fits on a sign. */
export const shortTarget = (target: string) => target.replace(/^https?:\/\//, "").replace(/\/$/, "");
export const pathOf = (location: string) => location.replace(/^https?:\/\/[^/]+/, "") || location;

export const worst = (scan: PastScan): Severity | undefined =>
  SEVERITIES.find((severity) => scan.summary.by_severity[severity] > 0);

export const found = ({ scan, summary }: PastScan) =>
  scan.mode === "source" ? `${count(summary.total, "thing")} to look at` : count(summary.total, "problem");

/** One sentence that says how the scan went. */
export function verdict({ scan, summary, checks }: Result): string {
  if (scan.status === "failed") return "This site couldn't be checked, so there are no results. This is not a pass.";
  if (summary.clear) return "No problems found, and every check that applies did its whole job.";
  if (summary.total === 0) {
    const unsure = checks.filter((check) => check.status !== "passed" && check.status !== "not_applicable").length;
    return `No problems found in what WAPT could check, but ${unsure} of its ${checks.length} checks saw only part of what they look for, or nothing at all.`;
  }
  if (scan.mode === "source") {
    return summary.total === 1 ? "One thing needs a look." : `${summary.total} things need a look.`;
  }
  const urgent = summary.by_severity.critical;
  if (urgent) return `${count(summary.total, "problem")} found. ${urgent === 1 ? "One needs" : `${urgent} need`} fixing today.`;
  return `${count(summary.total, "problem")} found.`;
}
