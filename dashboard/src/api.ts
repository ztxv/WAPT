import type { Job, PastScan, Result, Session, Site } from "./types";

// The first number of the result formats this dashboard can show. The API brings format 1 up to date.
const KNOWN_FORMATS = ["1", "2"];

/** The API didn't answer at all, so WAPT has probably been stopped. */
export class OfflineError extends Error {}

/** The API answered and said no. The message is written for the person using the dashboard. */
export class RefusedError extends Error {}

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
  set(online: boolean) {
    if (online === this.online) return;
    this.online = online;
    this.listeners.forEach((listener) => listener());
  }
}

export const connection = new Connection();

async function request<T>(path: string, options: RequestInit = {}): Promise<T> {
  let reply: Response;
  try {
    reply = await fetch(path, { ...options, signal: AbortSignal.timeout(10_000) });
  } catch {
    connection.set(false);
    throw new OfflineError("WAPT isn't answering.");
  }
  connection.set(true);
  const body = await reply.json().catch(() => null);
  if (!reply.ok) {
    throw new RefusedError(
      typeof body?.detail === "string" ? body.detail : `WAPT answered with an error (status ${reply.status}).`,
    );
  }
  return body as T;
}

/** Fetching this also refreshes the token, which changes whenever WAPT is restarted. */
export async function getSession(): Promise<Session> {
  connection.session = await request<Session>("/api/session");
  return connection.session;
}

export const getScope = () => request<{ file: string; sites: Site[] }>("/api/scope");
export const getScans = () => request<{ scans: PastScan[]; running: Job | null }>("/api/scans");
export const getProgress = (id: string) => request<Job>(`/api/scans/${encodeURIComponent(id)}/progress`);

export async function getResult(id: string): Promise<Result> {
  const result = await request<Result>(`/api/scans/${encodeURIComponent(id)}`);
  if (!KNOWN_FORMATS.includes(result.format_version.split(".", 1).join())) {
    throw new RefusedError("This result was saved in a format this dashboard doesn't know. Open its saved report instead.");
  }
  return result;
}

export async function startScan(address: string): Promise<Job> {
  const { token } = await getSession();
  return request<Job>("/api/scans", {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-WAPT-Token": token },
    body: JSON.stringify({ address }),
  });
}
