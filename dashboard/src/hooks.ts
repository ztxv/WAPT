import { useCallback, useEffect, useState, useSyncExternalStore } from "react";
import { connection, OfflineError } from "./api";

/** The part of the address after "#/", split at each slash. */
export function useRoute(): string[] {
  const hash = useSyncExternalStore(
    (changed) => {
      addEventListener("hashchange", changed);
      return () => removeEventListener("hashchange", changed);
    },
    () => location.hash,
  );
  return hash.replace(/^#\/?/, "").split("/").filter(Boolean);
}

export const useOnline = () => useSyncExternalStore(connection.subscribe, connection.getOnline);

export function useMedia(query: string): boolean {
  return useSyncExternalStore(
    (changed) => {
      const media = matchMedia(query);
      media.addEventListener("change", changed);
      return () => media.removeEventListener("change", changed);
    },
    () => matchMedia(query).matches,
  );
}

export type Loaded<T> =
  | { state: "loading" }
  | { state: "ready"; data: T }
  | { state: "error"; message: string };

/**
 * Load something, keeping loading and error states apart. Loads again when `key` changes.
 * The returned function loads again on request; "quietly" keeps the current data on screen.
 */
export function useLoad<T>(load: () => Promise<T>, key: string): [Loaded<T>, (how?: "quietly") => void] {
  const [value, setValue] = useState<Loaded<T>>({ state: "loading" });
  const [attempt, setAttempt] = useState(0);
  const online = useOnline();
  useEffect(() => {
    let current = true;
    load().then(
      (data) => current && setValue({ state: "ready", data }),
      (error: Error) =>
        current &&
        setValue((before) =>
          // If WAPT stops, what's already on screen is still worth reading.
          before.state === "ready" && error instanceof OfflineError ? before : { state: "error", message: error.message },
        ),
    );
    return () => {
      current = false;
    };
    // `load` is a new function on every render, so `key` stands in for it. `online` is here so
    // the page fills itself in when WAPT comes back.
  }, [key, attempt, online]);
  const again = useCallback((how?: "quietly") => {
    if (how !== "quietly") setValue({ state: "loading" });
    setAttempt((n) => n + 1);
  }, []);
  return [value, again];
}

export function useTitle(title: string) {
  useEffect(() => {
    document.title = title ? `${title} | WAPT` : "WAPT";
  }, [title]);
}
