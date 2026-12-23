import type { Check, Result } from "../types";
import { count } from "../text";

const WORDS: Record<Check["status"], string> = {
  passed: "Passed",
  findings: "Problems found",
  could_not_check: "Couldn't check",
  not_applicable: "Doesn't apply",
};

export function Checks({ result }: { result: Result }) {
  const { coverage } = result;
  return (
    <section aria-labelledby="checks-title" id="checks">
      <h2 id="checks-title">What was checked</h2>
      <dl className="checks">
        {result.checks.map((check) => (
          <div key={check.id}>
            <dt>{check.title}</dt>
            <dd>
              <strong className={check.status}>{WORDS[check.status]}</strong>
              {check.problems.map((text) => (
                <p key={text}>{check.status === "findings" && "Couldn't check: "}{text}</p>
              ))}
              {check.notes.map((text) => (
                <p key={text}>{text}</p>
              ))}
            </dd>
          </div>
        ))}
      </dl>
      <details>
        <summary>
          {result.scan.mode === "source" ? count(coverage.pages.length, "file") : `${count(coverage.pages.length, "page")} and ${count(coverage.scripts.length, "script")}`}{" "}
          looked at{coverage.requests_sent > 0 && `, using ${count(coverage.requests_sent, "request")}`}
        </summary>
        {coverage.notes.map((text) => (
          <p key={text}>{text}</p>
        ))}
        <ul>
          {[...coverage.pages, ...coverage.scripts].map((place) => (
            <li key={place}>
              <code>{place}</code>
            </li>
          ))}
        </ul>
      </details>
    </section>
  );
}
