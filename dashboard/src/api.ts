import type { Comparison, Job, KindId, PastScan, Proof, Result, Session, Settings, Site } from "./types";

// The first number of the result formats this dashboard can show. The API brings format 1 up to date.
const KNOWN_FORMATS = ["1", "2"];

/** The API didn't answer at all, so WAPT has probably been stopped. */
export class OfflineError extends Error {}

/** The API answered and said no. The message is written for the person using the dashboard. */
export class RefusedError extends Error {
  constructor(
    message: string,
    /** One word for what kind of no it was, such as not_proven or busy. */
    readonly reason: string,
  ) {
    super(message);
  }
}

type Listener = () => void;

/** Whether WAPT is answering. Every request updates this, and screens subscribe to it. */
class Connection {
  online = true;
  session: Session | null = null;
  private listeners = new Set<Listener>();

  subscribe = (listener: Listener) => {
    this.listeners.add(listener);
    return () => void this.listeners.delete(listener);
  };
  getOnline = () => this.online;
  getSession = () => this.session;
  setOnline(online: boolean) {
    if (online === this.online) return;
    this.online = online;
    this.listeners.forEach((listener) => listener());
  }
  setSession(session: Session) {
    if (session.token === this.session?.token) return;
    this.session = session;
    this.listeners.forEach((listener) => listener());
  }
}

export const connection = new Connection();

async function ask(path: string, options: RequestInit = {}, seconds = 10): Promise<Response> {
  let reply: Response;
  try {
    reply = await fetch(path, { ...options, signal: AbortSignal.timeout(seconds * 1000) });
  } catch (error) {
    // A slow site can outlast the check deadline even while the dashboard is online.
    if (error instanceof DOMException && error.name === "TimeoutError" && path.startsWith("/api/sites/") && path.endsWith("/check")) {
      throw new RefusedError("The ownership check timed out.", "verification_timeout");
    }
    connection.setOnline(false);
    throw new OfflineError("WAPT isn't answering.");
  }
  connection.setOnline(true);
  if (!reply.ok) {
    const body = await reply.json().catch(() => null);
    throw new RefusedError(
      typeof body?.detail === "string" ? body.detail : `WAPT answered with an error (status ${reply.status}).`,
      typeof body?.reason === "string" ? body.reason : "other",
    );
  }
  return reply;
}

async function request<T>(path: string, options?: RequestInit, seconds?: number): Promise<T> {
  const reply = await ask(path, options, seconds);
  return (await reply.json().catch(() => null)) as T;
}

/** Fetching this also refreshes the token, which changes whenever WAPT is restarted. */
export async function getSession(): Promise<Session> {
  const session = await request<Session>("/api/session");
  connection.setSession(session);
  return session;
}

/** Everything that changes something needs the session token. */
async function change<T>(method: "POST" | "PUT" | "DELETE", path: string, body?: object, seconds?: number): Promise<T> {
  const { token } = await getSession();
  const headers: Record<string, string> = { "X-WAPT-Token": token };
  if (body) headers["Content-Type"] = "application/json";
  return request<T>(path, { method, headers, body: body ? JSON.stringify(body) : null }, seconds);
}

const at = encodeURIComponent;

export const getSites = () => request<{ file: string; sites: Site[] }>("/api/scope");
export const addSite = (address: string) => change<Proof>("POST", "/api/sites", { address });
export const removeSite = (host: string) => change<unknown>("DELETE", `/api/sites/${at(host)}`);
export const getProof = (host: string) => request<Proof>(`/api/sites/${at(host)}/proof`);

export type Verification =
  | { state: "verified"; how: "dns" | "file"; token: string }
  | { state: "local-override" | "timeout" };

export async function checkSite(host: string): Promise<Verification> {
  try {
    const result = await change<{ proven: boolean; how: string; token: string }>(
      "POST", `/api/sites/${at(host)}/check`, {}, 60,
    );
    if (
      result?.proven !== true ||
      (result.how !== "dns" && result.how !== "file") ||
      typeof result.token !== "string" ||
      !result.token.trim()
    ) {
      throw new Error("WAPT did not return a verified token.");
    }
    return { state: "verified", how: result.how, token: result.token };
  } catch (error) {
    // Only a missing challenge file enters this UI state. An API 404 may mean an unknown site.
    if (error instanceof RefusedError) {
      if (error.reason === "file_missing") return { state: "local-override" };
      if (error.reason === "verification_timeout") return { state: "timeout" };
    }
    throw error;
  }
}

export const getSettings = () => request<Settings>("/api/settings");
export const saveSettings = (changes: Partial<Pick<Settings, "usual_scan" | "requests_per_second">>) =>
  change<Settings>("PUT", "/api/settings", changes);

export const getScans = () => request<{ scans: PastScan[]; running: Job | null }>("/api/scans");
export const startScan = (address: string, kind: KindId) => change<Job>("POST", "/api/scans", { address, kind });
export const getProgress = (id: string) => request<Job>(`/api/scans/${at(id)}/progress`);
export const deleteScan = (id: string) => change<{ undo_seconds: number }>("DELETE", `/api/scans/${at(id)}`);
export const restoreScan = (id: string) => change<unknown>("POST", `/api/scans/${at(id)}/restore`);
export const getChanges = (id: string) =>
  request<{ comparison: Comparison | null; why: string | null }>(`/api/scans/${at(id)}/changes`);

/** The report as a file, with the name that WAPT gives it. */
export async function getReport(id: string) {
  const reply = await ask(`/api/scans/${at(id)}/report`);
  const name = /filename\*=UTF-8''(.+)/.exec(reply.headers.get("Content-Disposition") ?? "")?.[1];
  return { file: await reply.blob(), name: decodeURIComponent(name ?? "WAPT report.html") };
}

export async function getResult(id: string): Promise<Result> {
  const result = await request<Result>(`/api/scans/${at(id)}`);
  if (!KNOWN_FORMATS.includes(result.format_version.split(".", 1).join())) {
    throw new RefusedError(
      "This scan was saved in a format this dashboard doesn't know. Its report in the scans folder still works.",
      "other",
    );
  }
  return result;
}
