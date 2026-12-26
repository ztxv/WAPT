import { count, statusWords } from "../text";
import type { Result } from "../types";

/** What each check did. "Couldn't check" and "nothing to check" matter as much as the findings. */
export function Checks({ result }: { result: Result }) {
  const { coverage, checks, scan } = result;
  return (
    <section className="checked" aria-labelledby="checks">
      <h2 id="checks" tabIndex={-1}>
        What was checked
      </h2>
      <dl className="checks">
        {checks.map((check) => (
          <div key={check.id} id={`check-${check.id}`}>
            <dt>{check.title}</dt>
            <dd>
              <strong>{statusWords(check)}</strong>
              {check.problems.map((text) => (
                <p key={text}>
                  {check.status !== "could_not_check" && "Couldn't check: "}
                  {text}
                </p>
              ))}
              {check.gaps.map((text) => (
                <p key={text}>Not covered: {text}</p>
              ))}
              {check.notes.map((text) => (
                <p key={text}>{text}</p>
              ))}
            </dd>
          </div>
        ))}
      </dl>
      {!!scan.turned_off?.length && <p className="off">Turned off in Settings, so not checked: {scan.turned_off.join(", ")}.</p>}
      <details>
        <summary>
          What WAPT looked at:{" "}
          {scan.mode === "source"
            ? count(coverage.pages.length, "file")
            : `${count(coverage.pages.length, "page")} and ${count(coverage.scripts.length, "script")}`}
          {coverage.requests_sent > 0 && `, using ${count(coverage.requests_sent, "request")}`}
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

export function goToChecks(id?: string) {
  const title = document.getElementById("checks");
  (id ? document.getElementById(`check-${id}`) : title)?.scrollIntoView({ block: id ? "center" : "start" });
  title?.focus({ preventScroll: true });
}
