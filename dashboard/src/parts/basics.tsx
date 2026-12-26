import { useEffect, useId, useState, type ReactNode } from "react";
import { capital } from "../text";
import { SEVERITIES, type BySeverity, type Finding, type Severity } from "../types";

/** The small square of a severity's color. The word is always next to it. */
export const Swatch = ({ severity }: { severity: Severity }) => <i className={`swatch ${severity}`} aria-hidden="true" />;

export const Level = ({ severity }: { severity: Severity }) => (
  <span className={`level ${severity}`}>
    <Swatch severity={severity} />
    {capital(severity)}
  </span>
);

/** How many of each severity, as one line. `most` is the number that fills the whole width. */
export function Bar({ counts, most }: { counts: BySeverity; most: number }) {
  const total = SEVERITIES.reduce((sum, name) => sum + counts[name], 0);
  return (
    <span className="bar" aria-hidden="true" style={{ width: `${(total / Math.max(1, most)) * 100}%` }}>
      {SEVERITIES.filter((name) => counts[name] > 0).map((name) => (
        <i key={name} className={name} style={{ flex: counts[name] }} />
      ))}
    </span>
  );
}

/** Low confidence means a person has to decide whether it is really a problem. */
export function Look({ finding }: { finding: Finding }) {
  return finding.confidence === "low" ? <em className="look">Needs a look</em> : null;
}

/** Something the person needs to know before going on. */
export function Notice({ title, children, urgent = false }: { title: string; children: ReactNode; urgent?: boolean }) {
  return (
    <section className="notice" role={urgent ? "alert" : undefined}>
      <h2>{title}</h2>
      {children}
    </section>
  );
}

export function Failed({ message, again }: { message: string; again: () => void }) {
  return (
    <>
      <h1 className="alone" tabIndex={-1}>
        This didn't load
      </h1>
      <p>{message}</p>
      <p className="choices">
        <button className="go" onClick={again}>
          Try again
        </button>
        <a className="quiet" href="#/past">
          Past scans
        </a>
      </p>
    </>
  );
}

/** On or off. It's a real checkbox, so the space bar works. */
export function Switch({ title, text, on, onChange }: { title: string; text: string; on: boolean; onChange: (on: boolean) => void }) {
  const id = useId();
  return (
    <label className="switch">
      <span>
        <b id={`${id}-title`}>{title}</b>
        <span id={`${id}-text`}>{text}</span>
      </span>
      <input
        type="checkbox"
        role="switch"
        checked={on}
        aria-labelledby={`${id}-title`}
        aria-describedby={`${id}-text`}
        onChange={(event) => onChange(event.target.checked)}
      />
    </label>
  );
}

/** Copies something, and says for two seconds if that worked. */
function useCopy(text: string) {
  const [copied, setCopied] = useState<"yes" | "no" | null>(null);
  useEffect(() => {
    if (!copied) return;
    const timer = setTimeout(() => setCopied(null), 2_000);
    return () => clearTimeout(timer);
  }, [copied]);
  const copy = () =>
    navigator.clipboard.writeText(text).then(
      () => setCopied("yes"),
      () => setCopied("no"),
    );
  return { copied, copy };
}

/** For text that is too long to show. If the browser won't copy it, it appears so it can be copied by hand. */
export function CopyButton({ text, title }: { text: string; title: string }) {
  const { copied, copy } = useCopy(text);
  const [failed, setFailed] = useState(false);
  if (copied === "no" && !failed) setFailed(true);
  return (
    <>
      <button type="button" className="go" onClick={copy} aria-label={title}>
        <span role="status">{copied === "yes" ? "Copied" : title}</span>
      </button>
      {failed && <textarea readOnly rows={8} value={text} aria-label={title} onFocus={(event) => event.target.select()} />}
    </>
  );
}

/** Something to copy exactly, with a button that does it. */
export function Copy({ text, label }: { text: string; label?: string }) {
  const { copied, copy } = useCopy(text);
  return (
    <span className="copy">
      <code>{text}</code>
      <button type="button" className="quiet" onClick={copy} aria-label={`Copy ${label ?? text}`}>
        <span role="status">{copied === "yes" ? "Copied" : copied === "no" ? "Select it instead" : "Copy"}</span>
      </button>
    </span>
  );
}

export const BackArrow = () => (
  <svg width="16" height="16" viewBox="0 0 18 18" fill="none" stroke="currentColor" strokeWidth="2" aria-hidden="true">
    <path d="M8 3 2 9l6 6M2 9h14" />
  </svg>
);

/** GitHub's own mark, unchanged, from their Octicons package. Only its color follows the text. */
export const GitHubMark = () => (
  <svg width="20" height="20" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true">
    <path d="M10.226 17.284c-2.965-.36-5.054-2.493-5.054-5.256 0-1.123.404-2.336 1.078-3.144-.292-.741-.247-2.314.09-2.965.898-.112 2.111.36 2.83 1.01.853-.269 1.752-.404 2.853-.404 1.1 0 1.999.135 2.807.382.696-.629 1.932-1.1 2.83-.988.315.606.36 2.179.067 2.942.72.854 1.101 2 1.101 3.167 0 2.763-2.089 4.852-5.098 5.234.763.494 1.28 1.572 1.28 2.807v2.336c0 .674.561 1.056 1.235.786 4.066-1.55 7.255-5.615 7.255-10.646C23.5 6.188 18.334 1 11.978 1 5.62 1 .5 6.188.5 12.545c0 4.986 3.167 9.12 7.435 10.669.606.225 1.19-.18 1.19-.786V20.63a2.9 2.9 0 0 1-1.078.224c-1.483 0-2.359-.808-2.987-2.313-.247-.607-.517-.966-1.034-1.033-.27-.023-.359-.135-.359-.27 0-.27.45-.471.898-.471.652 0 1.213.404 1.797 1.235.45.651.921.943 1.483.943.561 0 .92-.202 1.437-.719.382-.381.674-.718.944-.943" />
  </svg>
);

