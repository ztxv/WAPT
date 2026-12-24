import { useEffect, useRef, useState } from "react";
import { useMedia } from "../hooks";
import { capital, pathOf } from "../text";
import { SEVERITIES, type Result, type Severity } from "../types";
import { Look, Sign } from "./basics";
import { FindingDetail } from "./FindingDetail";

/** All findings, with the chosen one beside the list. `selectedId` comes from the address. */
export function Findings({ result, selectedId }: { result: Result; selectedId: string | undefined }) {
  const [filter, setFilter] = useState<Severity | null>(null);
  const narrow = useMedia("(max-width: 60rem)");
  const section = useRef<HTMLElement>(null);

  const shown = result.findings.filter((finding) => !filter || finding.severity === filter);
  const chosen = result.findings.find((finding) => finding.id === selectedId);
  // On a wide screen the space beside the list is never left empty.
  const visible = chosen && (!filter || chosen.severity === filter) ? chosen : narrow ? undefined : shown[0];

  // Following a "fix this first" link to something the filter hides turns the filter off.
  useEffect(() => {
    if (chosen) setFilter((current) => (current && current !== chosen.severity ? null : current));
  }, [chosen]);
  useEffect(() => {
    // "Fix this first" links are above the list, so bring the detail into view.
    if (chosen && !narrow && section.current && section.current.getBoundingClientRect().top > innerHeight * 0.6) {
      section.current.scrollIntoView();
    }
  }, [chosen, narrow]);

  const base = `#/scan/${result.scan.id}`;
  return (
    <section ref={section} className="findings" aria-labelledby="findings-title">
      <h2 id="findings-title">Everything WAPT found</h2>
      <div className="filters" role="group" aria-label="Show findings by severity">
        <button aria-pressed={filter === null} onClick={() => setFilter(null)}>
          All <b>{result.summary.total}</b>
        </button>
        {SEVERITIES.filter((severity) => result.summary.by_severity[severity] > 0).map((severity) => (
          <button key={severity} aria-pressed={filter === severity} onClick={() => setFilter(severity)}>
            <i className={`swatch ${severity}`} aria-hidden="true" />
            {capital(severity)} <b>{result.summary.by_severity[severity]}</b>
          </button>
        ))}
      </div>
      <div className="split">
        <ul className="rows">
          {shown.map((finding) => (
            <li key={finding.id}>
              <a href={`${base}/${finding.id}`} aria-current={finding === visible ? "true" : undefined}>
                <Sign severity={finding.severity} />
                <span>
                  <strong>{finding.title}</strong>
                  <small>
                    {pathOf(finding.location)} <Look finding={finding} />
                  </small>
                </span>
              </a>
            </li>
          ))}
        </ul>
        {!narrow && visible && <FindingDetail key={visible.id} finding={visible} />}
      </div>
    </section>
  );
}
