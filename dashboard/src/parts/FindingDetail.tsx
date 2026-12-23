import { capital } from "../text";
import type { Finding } from "../types";
import { Look, Sign } from "./basics";

const CONFIDENCE = {
  high: "WAPT saw direct proof.",
  medium: "The evidence is strong, but part of it relies on names or common patterns.",
  low: "This looks like a problem, but a person has to check it.",
};

/** Turn the plain text of a fix into a summary, numbered steps, and code for header lines. */
function Fix({ text }: { text: string }) {
  const [summary, ...lines] = text.split("\n");
  const blocks: { kind: "step" | "code" | "text"; lines: string[] }[] = [];
  for (const line of lines) {
    const kind = /^\d+\. /.test(line) ? "step" : /^[A-Z][\w-]*-[\w-]+: \S/.test(line) ? "code" : "text";
    const last = blocks.at(-1);
    if (last?.kind === kind) last.lines.push(line);
    else blocks.push({ kind, lines: [line] });
  }
  return (
    <>
      <p className="lead">{summary}</p>
      {blocks.map(({ kind, lines }, index) => {
        if (kind === "code") return <pre key={index}>{lines.join("\n")}</pre>;
        if (kind === "text") return lines.map((line) => <p key={line}>{line}</p>);
        return (
          <ol key={index}>
            {lines.map((line) => (
              <li key={line}>{line.replace(/^\d+\. /, "")}</li>
            ))}
          </ol>
        );
      })}
    </>
  );
}

/** Everything here can include text from the scanned site. React escapes all of it. */
export function FindingDetail({ finding }: { finding: Finding }) {
  return (
    <article className="detail" aria-labelledby="finding-title">
      <div>
        <Sign severity={finding.severity} large /> <Look finding={finding} />
      </div>
      <h2 id="finding-title" tabIndex={-1}>
        {finding.title}
      </h2>
      <p>{finding.what}</p>

      <h3>How to fix it</h3>
      <Fix text={finding.fix} />

      <h3>Evidence</h3>
      <dl className="evidence">
        {[{ label: "Where", value: finding.location }, ...finding.evidence].map(({ label, value }) => (
          <div key={label}>
            <dt>{label}</dt>
            <dd>
              <pre>{value}</pre>
            </dd>
          </div>
        ))}
      </dl>

      <h3>Why it matters</h3>
      <p>{finding.why}</p>

      <h3>How sure WAPT is</h3>
      <p>
        {capital(finding.confidence)} confidence. {CONFIDENCE[finding.confidence]}
      </p>

      <h3>Read more</h3>
      <ul>
        {finding.references.map((reference) => (
          <li key={reference.id}>
            <a href={reference.url} target="_blank" rel="noreferrer">
              {reference.id}: {reference.title}
            </a>
          </li>
        ))}
      </ul>
      <p className="quiet">Rule {finding.rule_id}</p>
    </article>
  );
}
