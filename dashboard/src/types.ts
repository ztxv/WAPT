/** What the API sends. docs/results-format.md is the reference for results; keep the two in step. */

export const SEVERITIES = ["critical", "high", "medium", "low", "info"] as const;
export type Severity = (typeof SEVERITIES)[number];
export type BySeverity = Record<Severity, number>;
export type KindId = "light" | "standard" | "deep";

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

export type Status =
  | "passed"
  | "findings"
  | "partly_checked"
  | "nothing_to_check"
  | "could_not_check"
  | "not_applicable";

export interface Check {
  id: string;
  title: string;
  status: Status;
  problems: string[];
  gaps: string[];
  notes: string[];
}

export interface ScanInfo {
  id: string;
  mode: "web" | "source";
  kind: KindId | null;
  target: string;
  status: "complete" | "incomplete" | "failed";
  error: string | null;
  /** Checks that were off in Settings. Not there in older results and source code scans. */
  turned_off?: string[];
  started_at: string;
  finished_at: string;
}

export interface Summary {
  total: number;
  by_severity: BySeverity;
  top_fixes: string[];
  /** Nothing was found and every check that applies did its whole job. */
  clear: boolean;
}

/** Something WAPT worked out. If it isn't sure, it has to be shown as a guess. */
export interface Known {
  name: string;
  sure: boolean;
  why: string;
}

export interface SiteInfo {
  hosted_by: Known | null;
  built_with: Known[];
  dns: { type: string; name: string; value: string }[];
  /** Null if outside lookups were off. */
  outside: {
    domain: { name: string; registrar: string | null; registered: string | null; expires: string | null } | null;
    subdomains: string[];
    seen_ports: number[];
    notes: string[];
  } | null;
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
  site_info?: SiteInfo;
}

export interface Session {
  token: string;
  version: string;
  reports_folder: string;
  commands: { serve: string; demo: string; source: string };
}

export interface Site {
  host: string;
  name: string;
  url: string | null;
  local: boolean;
  proven: boolean;
}

/** The DNS record that shows a site is yours. */
export interface Proof extends Site {
  dns: { type: string; name: string; value: string };
}

export interface Job {
  id: string;
  target: string;
  site: string;
  kind: KindId;
  state: "running" | "finished" | "refused" | "crashed";
  message: string;
  reason: string | null;
  checks: JobCheck[];
}

export interface JobCheck {
  id: string;
  title: string;
  state: "waiting" | "checking" | "done";
  result: { status: Status; words: string; by_severity: BySeverity } | null;
}

/** What came out of looking at one problem again. */
export interface Recheck {
  state: "fixed" | "still_there" | "unknown";
  why: string | null;
  /** Other problems that the same check found this time and not before. */
  also: string[];
}

export interface PastScan {
  scan: ScanInfo;
  summary: Summary;
  /** The site in the words people know it by. Scans of the same site have the same one. */
  site: string;
  can_scan_again: boolean;
}

export interface Kind {
  id: KindId;
  name: string;
  headline: string;
  text: string;
  max_pages: number;
  max_requests: number;
  /** The scope file allows less than this kind would normally do. */
  lowered: boolean;
}

export interface Settings {
  usual_scan: KindId;
  requests_per_second: number;
  slowest: number;
  fastest: number;
  scope_file: string;
  scope_speed: number | null;
  kinds: Kind[];
  checks: { id: string; title: string; text: string; on: boolean }[];
  skip_pages: string[];
  /** WAPT may ask public services about a site's domain. */
  outside_lookups: boolean;
}

/** What can be saved. `checks` only holds the ones to change. */
export interface SettingsChanges {
  usual_scan?: KindId;
  requests_per_second?: number;
  checks?: Record<string, boolean>;
  skip_pages?: string[];
  outside_lookups?: boolean;
}

export const CHANGES = ["fixed", "new", "still_there", "not_checked"] as const;
export type Change = (typeof CHANGES)[number];
export type ComparedFinding = Finding & { reason: string | null };

export type Comparison = Record<Change, ComparedFinding[]> & {
  older: ScanInfo;
  newer: ScanInfo;
  summary: Record<Change, number>;
  notes: string[];
};
