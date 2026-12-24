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

// During a change the browser sends every click to <html> instead of what is under the pointer, even with
// pointer-events: none on the moving pictures. So a press ends the change, and its click is passed on.

let press = { x: NaN, y: NaN };

addEventListener(
  "pointerdown",
  (event) => {
    press = { x: event.clientX, y: event.clientY };
    current?.skipTransition();
  },
  true,
);

// Pressing the middle button on <html> starts scrolling on a long page, and then its click never comes.
addEventListener(
  "mousedown",
  (event) => {
    if (event.button !== 1 || event.target !== root) return;
    if (document.elementFromPoint(event.clientX, event.clientY)?.closest("a[href]")) event.preventDefault();
  },
  true,
);

function passOn(event: MouseEvent) {
  if (event.target !== root || !event.isTrusted) return;
  current?.skipTransition(); // it can also start between the press and the click
  const { clientX: x, clientY: y } = event;
  if (Math.hypot(x - press.x, y - press.y) > 10) return; // pressed somewhere else and dragged here
  const under = document.elementFromPoint(x, y);
  if (!under || under === root) return;
  event.stopImmediatePropagation();
  under.closest<HTMLElement>("input, textarea, select")?.focus();
  if (event.type === "click") {
    under.dispatchEvent(new PointerEvent("click", event)); // the same one, with its keys, so Ctrl still opens a new tab
  } else if (event.button === 1 && under.closest("a[href]")) {
    // Browsers ignore a middle click that comes from code, and do take one with Ctrl (or Command) for the same thing.
    under.dispatchEvent(new MouseEvent("click", { bubbles: true, cancelable: true, view: window, ctrlKey: true, metaKey: true }));
  }
}
addEventListener("click", passOn, true);
addEventListener("auxclick", passOn, true);
