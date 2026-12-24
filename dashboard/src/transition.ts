/** Changing the whole page at once, with the browser's View Transitions. Without them it simply changes. */

const root = document.documentElement;
const calm = matchMedia("(prefers-reduced-motion: reduce)");
let current: ViewTransition | null = null;

/** `update` has to change the page before it returns. styles.css says what each kind looks like. */
export function transition(kind: "page" | "theme", update: () => void) {
  if (!document.startViewTransition || calm.matches || document.hidden) return update();
  current?.skipTransition(); // never make anyone wait for the one before
  root.dataset.changing = kind;
  const started = document.startViewTransition(update);
  current = started;
  started.ready.catch(() => undefined); // skipped, which is fine
  started.finished
    .catch(() => undefined)
    .then(() => {
      if (current !== started) return;
      current = null;
      delete root.dataset.changing;
    });
}
