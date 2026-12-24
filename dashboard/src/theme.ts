import { useSyncExternalStore } from "react";
import { transition } from "./transition";

/** What was chosen: match the computer, light or dark. Kept in this browser only. */
export type Look = "system" | "light" | "dark";

const KEY = "wapt-look";
const root = document.documentElement;
const darkComputer = matchMedia("(prefers-color-scheme: dark)");
const listeners = new Set<() => void>();
const changed = () => listeners.forEach((listener) => listener());
darkComputer.addEventListener("change", changed);

function read(): Look {
  const look = root.dataset.theme;
  return look === "light" || look === "dark" ? look : "system";
}

export const isDark = () => (read() === "system" ? darkComputer.matches : read() === "dark");

export function onThemeChange(listener: () => void) {
  listeners.add(listener);
  return () => void listeners.delete(listener);
}

export const useLook = () => useSyncExternalStore(onThemeChange, read);
export const useDark = () => useSyncExternalStore(onThemeChange, isDark);

/** The last choice, which the page may not show yet. */
let chosen = read();

function save() {
  try {
    if (chosen === "system") localStorage.removeItem(KEY);
    else localStorage.setItem(KEY, chosen);
  } catch {
    // Storage can be turned off. The choice then lasts until the page is closed.
  }
}

function apply() {
  if (chosen === "system") delete root.dataset.theme;
  else root.dataset.theme = chosen;
  changed();
}

/** Change the colors. They spread out in a circle from the middle of `from`, and nothing else moves. */
export function setLook(look: Look, from: Element) {
  chosen = look;
  save(); // before anything moves, so that refreshing right away can't lose it
  const willBeDark = look === "system" ? darkComputer.matches : look === "dark";
  if (willBeDark === isDark()) return apply();
  const box = from.getBoundingClientRect();
  const x = box.left + box.width / 2;
  const y = box.top + box.height / 2;
  root.style.setProperty("--from-x", `${x}px`);
  root.style.setProperty("--from-y", `${y}px`);
  root.style.setProperty("--reach", `${Math.hypot(Math.max(x, innerWidth - x), Math.max(y, innerHeight - y))}px`);
  transition("theme", apply);
}

// -- reading theme.css from code -------------------------------------------------------------

/** A speed from theme.css in milliseconds. They are all 0 when someone prefers reduced motion. */
export function speed(name: string): number {
  const text = getComputedStyle(root).getPropertyValue(`--${name}`).trim();
  return parseFloat(text) * (text.endsWith("ms") ? 1 : 1000) || 0;
}

export const ease = () => getComputedStyle(root).getPropertyValue("--ease").trim();

export type Rgb = [number, number, number];

/** Colors from theme.css as numbers, for the canvas. A hidden element works out light-dark() for us. */
export function colors<Name extends string>(...names: Name[]): Record<Name, Rgb> {
  const probe = document.createElement("i");
  document.body.append(probe);
  const found = {} as Record<Name, Rgb>;
  for (const name of names) {
    probe.style.color = `var(--${name})`;
    const [r = 0, g = 0, b = 0] = getComputedStyle(probe).color.match(/[\d.]+/g)?.map(Number) ?? [];
    found[name] = [r, g, b];
  }
  probe.remove();
  return found;
}
