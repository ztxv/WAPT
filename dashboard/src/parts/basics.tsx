import type { ReactNode } from "react";
import { useOnline } from "../hooks";
import { capital } from "../text";
import type { Severity } from "../types";

/** A severity, always as a word on a colored road sign and never as color alone. */
export function Sign({ severity, large = false }: { severity: Severity; large?: boolean }) {
  return <span className={`sign ${severity}${large ? " large" : ""}`}>{capital(severity)}</span>;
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

export function Loading({ what }: { what: string }) {
  return (
    <p className="loading" role="status">
      Loading {what}
    </p>
  );
}

export function Failed({ message, again }: { message: string; again: () => void }) {
  // When WAPT isn't answering, the message at the top of the page already says so.
  if (!useOnline()) return null;
  return (
    <Notice title="This didn't load" urgent>
      <p>{message}</p>
      <button onClick={() => again()}>Try again</button>
    </Notice>
  );
}
