import { useSyncExternalStore } from "react";
import { flushSync } from "react-dom";
import { connection, getChanges, getProgress, getResult, getScans, getSession, getSettings, getSites } from "./api";
import { transition } from "./transition";
import { CHANGES, SEVERITIES, type Change, type Comparison, type Job, type PastScan, type Result, type Settings, type Severity, type Site } from "./types";

/**
 * Which screen is open, kept in the address so the back button works:
 *   #/  #/past  #/settings  #/scan/<id>?severity=high&open=<finding>
 */
export type Route =
  | { screen: "new" | "past" | "settings" }
  | ({ screen: "scan"; id: string } & Filter);

/** What is picked on a results page. */
export interface Filter {
  severity?: Severity | undefined;
  area?: string | undefined;
  change?: Change | undefined;
  open?: string | undefined;
}

export interface ScanData {
  /** Set while the scan runs, and if it was refused. */
  job: Job | null;
  result: Result | null;
  changes: { comparison: Comparison | null; why: string | null };
  site: string;
  canScanAgain: boolean;
}

export type Page =
  | { screen: "new"; sites: Site[]; settings: Settings; scans: PastScan[]; running: Job | null }
  | { screen: "past"; scans: PastScan[]; running: Job | null }
  | { screen: "settings"; settings: Settings }
  | ({ screen: "scan" } & ScanData)
  | { screen: "failed"; message: string };

interface Shown {
  route: Route;
  page: Page | null;
  /** The site whose name glides between its row in the list and the title of its results. */
  gliding: string | null;
}

export function parse(hash: string): Route {
  const [path = "", query = ""] = hash.replace(/^#\/?/, "").split("?", 2);
  const [screen, id, finding] = path.split("/").filter(Boolean);
  if (screen === "past" || screen === "settings") return { screen };
  if (screen !== "scan" || !id) return { screen: "new" };
  const values = new URLSearchParams(query);
  const severity = SEVERITIES.find((name) => name === values.get("severity"));
  const change = CHANGES.find((name) => name === values.get("change"));
  return { screen, id, severity, change, area: values.get("area") ?? undefined, open: values.get("open") ?? finding };
}

export function hrefOf(route: Route): string {
  if (route.screen !== "scan") return route.screen === "new" ? "#/" : `#/${route.screen}`;
  const values = new URLSearchParams();
  for (const name of ["severity", "area", "change", "open"] as const) {
    if (route[name]) values.set(name, route[name]);
  }
  const query = values.toString();
  return `#/scan/${route.id}${query && `?${query}`}`;
}

const NO_CHANGES = { comparison: null, why: null };

async function loadScan(id: string): Promise<Page> {
  const job = await getProgress(id);
  if (job.state !== "finished") {
    return { screen: "scan", job, result: null, changes: NO_CHANGES, site: job.site, canScanAgain: true };
  }
  const [result, changes, { scans }] = await Promise.all([getResult(id), getChanges(id), getScans()]);
  const canScanAgain = scans.find(({ scan }) => scan.id === id)?.can_scan_again ?? false;
  return { screen: "scan", job: null, result, changes, site: job.site, canScanAgain };
}

/** Get everything a screen shows before it opens, so it never appears half empty. */
export async function load(route: Route): Promise<Page> {
  try {
    if (!connection.session) await getSession();
    if (route.screen === "scan") return await loadScan(route.id);
    if (route.screen === "settings") return { screen: "settings", settings: await getSettings() };
    if (route.screen === "past") return { screen: "past", ...(await getScans()) };
    const [{ sites }, settings, past] = await Promise.all([getSites(), getSettings(), getScans()]);
    return { screen: "new", sites, settings, ...past };
  } catch (error) {
    return { screen: "failed", message: (error as Error).message };
  }
}

const siteOf = (page: Page | null) => (page?.screen === "scan" ? page.site : null);
const samePlace = (a: Route, b: Route) => a.screen === b.screen && (a.screen !== "scan" || (b.screen === "scan" && a.id === b.id));

class Router {
  private shown: Shown = { route: parse(location.hash), page: null, gliding: null };
  private listeners = new Set<() => void>();
  private turn = 0;
  private scrolls = new Map<number, number>();
  private entry = 0;
  /** The entry that is on the screen. While the next one loads, scrolling still belongs to this one. */
  private showing = 0;
  private goingBack = false;

  constructor() {
    history.scrollRestoration = "manual";
    this.entry = typeof history.state?.entry === "number" ? history.state.entry : Date.now();
    history.replaceState({ ...history.state, entry: this.entry }, "");
    addEventListener("scroll", () => this.scrolls.set(this.showing, scrollY), { passive: true });
    addEventListener("popstate", () => {
      // The back and forward buttons, and someone typing in the address bar.
      this.goingBack = false;
      if (typeof history.state?.entry !== "number") history.replaceState({ entry: this.entry + 1 }, "");
      this.entry = history.state.entry;
      void this.show(parse(location.hash));
    });
    addEventListener("click", (event) => {
      const link = (event.target as Element).closest?.("a");
      const plain = event.button === 0 && !event.ctrlKey && !event.metaKey && !event.shiftKey && !event.altKey;
      if (!plain || !link?.getAttribute("href")?.startsWith("#/")) return;
      event.preventDefault();
      this.go(parse(link.hash));
    });
    void this.show(this.shown.route);
  }

  subscribe = (listener: () => void) => {
    this.listeners.add(listener);
    return () => void this.listeners.delete(listener);
  };
  get = () => this.shown;

  private set(shown: Partial<Shown>) {
    this.shown = { ...this.shown, ...shown };
    this.listeners.forEach((listener) => listener());
  }

  /** Open a screen. `page` is for when its data is already here. */
  go(route: Route, page?: Page) {
    // The address, not what is shown: another screen may still be on its way, and this click is about leaving that.
    if (!page && hrefOf(route) === hrefOf(parse(location.hash))) {
      return scrollTo({ top: 0, behavior: "smooth" });
    }
    this.push(route);
    void this.show(route, page);
  }

  private push(route: Route, state = {}) {
    this.entry++;
    this.scrolls.delete(this.entry);
    history.pushState({ ...state, entry: this.entry }, "", hrefOf(route));
  }

  /**
   * Pick or drop a filter, or open or close a finding. Each pick is one step for the back button.
   * Swapping one pick for another isn't a new step, and dropping it goes back to the step before.
   */
  pick(name: "filter" | "open", next: Filter, step: "add" | "swap" | "drop") {
    const { route } = this.shown;
    if (route.screen !== "scan") return;
    const to: Route = { screen: "scan", id: route.id, ...next };
    const lastPick = history.state?.picked;
    if (step === "drop" && lastPick === name && history.state.before === hrefOf(to) && !this.goingBack) {
      this.goingBack = true;
      history.back();
    } else if (step === "swap" && lastPick === name) {
      history.replaceState({ ...history.state }, "", hrefOf(to));
      this.set({ route: to });
    } else {
      this.push(to, { picked: name, before: hrefOf(route) });
      this.showing = this.entry;
      this.set({ route: to });
    }
  }

  private async show(route: Route, ready?: Page) {
    const turn = ++this.turn;
    const entry = this.entry;
    if (!ready && this.shown.page && this.shown.page.screen !== "failed" && samePlace(route, this.shown.route)) {
      this.showing = entry;
      return this.set({ route });
    }
    const page = ready ?? (await load(route));
    if (turn !== this.turn) return; // something else was opened in the meantime
    const first = this.shown.page === null;
    const top = this.scrolls.get(entry) ?? 0;
    const update = () => {
      this.showing = entry;
      flushSync(() => this.set({ route, page }));
      scrollTo(0, top);
      if (!first) document.querySelector<HTMLElement>("main h1")?.focus({ preventScroll: true });
    };
    if (first) return update();
    flushSync(() => this.set({ gliding: siteOf(page) ?? siteOf(this.shown.page) }));
    transition("page", update);
  }

  /** Load the open screen again and leave everything else as it is. */
  async refresh() {
    const { route } = this.shown;
    const turn = this.turn;
    const page = await load(route);
    if (turn === this.turn && samePlace(route, this.shown.route)) this.set({ page });
  }

  /** Change what the open screen shows, if it's still the same screen. */
  replace(from: Page, page: Page) {
    if (this.shown.page === from) this.set({ page });
  }
}

export const router = new Router();
export const useShown = () => useSyncExternalStore(router.subscribe, router.get);
