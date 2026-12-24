import { useEffect, useLayoutEffect, useRef, type PointerEvent } from "react";
import { ASLEEP, Eye, type Look } from "../eye";
import { onThemeChange, speed } from "../theme";
import { SEVERITIES, type BySeverity, type Severity } from "../types";

interface Props {
  /** 0 is asleep, 1 is wide open. */
  open: number;
  counts: BySeverity;
  picked?: Severity | undefined;
  /** Nothing was found, and the scan is over: a plain gray iris. */
  plain?: boolean;
  /** What a screen reader says. Left out while the eye is asleep, when it's only decoration. */
  label?: string;
  /** The buttons next to the eye do the same, so this is only a shortcut for a mouse or a finger. */
  onPick?: (severity: Severity) => void;
}

/** The eye. Its iris is the ring of severities, and the number of problems is in the pupil. */
export function EyeView({ open, counts, picked, plain = false, label, onPick }: Props) {
  const canvas = useRef<HTMLCanvasElement>(null);
  const number = useRef<HTMLElement>(null);
  const eye = useRef<Eye | null>(null);

  useLayoutEffect(() => {
    const drawing = new Eye(canvas.current!, (look) => {
      const text = String(Math.round(look.number));
      if (number.current!.textContent !== text) number.current!.textContent = text;
      number.current!.dataset.shown = String(look.open > 0.55);
    });
    eye.current = drawing;
    drawing.draw();
    const stopWatching = onThemeChange(() => drawing.refresh());
    const sizes = new ResizeObserver(() => drawing.draw());
    sizes.observe(canvas.current!);
    return () => {
      stopWatching();
      sizes.disconnect();
      drawing.stop();
    };
  }, []);

  const parts = SEVERITIES.map((name) => counts[name]);
  const total = parts.reduce((a, b) => a + b, 0);
  const key = JSON.stringify([open, parts, picked, plain]);
  useEffect(() => {
    const drawing = eye.current!;
    const look: Look = {
      open,
      counts: total > 0 ? parts : ASLEEP.counts,
      weights: SEVERITIES.map((name) => (!picked || picked === name ? 1 : 0)),
      number: picked ? counts[picked] : total,
      plain: plain ? 1 : 0,
    };
    // Waking up from fully asleep is worth a moment. Everything after that is quick.
    const waking = drawing.look.open === 0 && open === 1;
    drawing.moveTo(look, speed(waking ? "eye-open" : "eye-step"));
    // `key` holds everything the look is made of.
  }, [key]);

  const partAt = (event: PointerEvent) => SEVERITIES[eye.current!.partAt(event.clientX, event.clientY)];
  return (
    <div className="eye" role={label ? "img" : undefined} aria-label={label} aria-hidden={label ? undefined : true}>
      <canvas
        ref={canvas}
        onPointerMove={onPick && ((event) => event.currentTarget.classList.toggle("on-part", !!partAt(event)))}
        onPointerUp={
          onPick &&
          ((event) => {
            const part = partAt(event);
            if (part) onPick(part);
          })
        }
      />
      <b ref={number} data-shown="false" />
    </div>
  );
}
