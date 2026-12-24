import { useSyncExternalStore } from "react";

/** A short message at the bottom of the page, sometimes with a button. It stays when the screen changes. */
export interface Toast {
  text: string;
  action?: { label: string; run: () => void };
}

let toast: Toast | null = null;
let timer: number | undefined;
const listeners = new Set<() => void>();

export function showToast(next: Toast | null, seconds = 8) {
  clearTimeout(timer);
  toast = next;
  if (next) timer = window.setTimeout(() => showToast(null), seconds * 1000);
  listeners.forEach((listener) => listener());
}

export const useToast = () =>
  useSyncExternalStore(
    (listener) => {
      listeners.add(listener);
      return () => void listeners.delete(listener);
    },
    () => toast,
  );
