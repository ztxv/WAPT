/** The scan result format. docs/results-format.md is the reference; keep the two in step. */

export const SEVERITIES = ["critical", "high", "medium", "low", "info"] as const;
export type Severity = (typeof SEVERITIES)[number];

export interface Finding {
  id: string;
  rule_id: string;
  check: string;
  title: string;
  severity: Severity;
  confidence: "high" | "medium" | "low";
  location: string;
  evidence: { label: string; value: string }[];
  what: string;
  why: string;
  fix: string;
  references: { id: string; title: string; url: string }[];
}

export interface Check {
  id: string;
  title: string;
  status: "passed" | "findings" | "partly_checked" | "nothing_to_check" | "could_not_check" | "not_applicable";
  problems: string[];
  gaps: string[];
  notes: string[];
}

export interface ScanInfo {
  id: string;
  mode: "web" | "source";
  target: string;
  status: "complete" | "incomplete" | "failed";
  error: string | null;
  started_at: string;
  finished_at: string;
}

export interface Summary {
  total: number;
  by_severity: Record<Severity, number>;
  top_fixes: string[];
  /** Nothing was found and every check that applies did its whole job. */
  clear: boolean;
}

export interface Result {
  format: string;
  format_version: string;
  tool: { name: string; version: string; rules_version: string };
  scan: ScanInfo;
  summary: Summary;
  checks: Check[];
  findings: Finding[];
  coverage: { pages: string[]; scripts: string[]; notes: string[]; requests_sent: number };
}

export interface Session {
  token: string;
  version: string;
  reports_folder: string;
}

export interface Site {
  host: string;
  name: string;
  url: string | null;
  local: boolean;
}

export interface Job {
  id: string;
  target: string;
  state: "running" | "finished" | "refused" | "crashed";
  step: number;
  total: number;
  message: string;
}

export interface PastScan {
  scan: ScanInfo;
  summary: Summary;
}
