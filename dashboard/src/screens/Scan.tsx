import { useEffect, useRef, useState } from "react";
import { getProgress, getResult, OfflineError } from "../api";
import { useLoad, useMedia, useTitle } from "../hooks";
import { Failed, Loading, Notice, Sign } from "../parts/basics";
import { Checks } from "../parts/Checks";
import { FindingDetail } from "../parts/FindingDetail";
import { Findings } from "../parts/Findings";
import { capital, shortTarget, verdict, when } from "../text";
import { SEVERITIES, type Job, type Result } from "../types";

/** One scan: its progress while it runs, then its results. */
export function Scan({ id, findingId }: { id: string; findingId: string | undefined }) {
  const [job, setJob] = useState<Job | null | undefined>(undefined); // null: not running

  useEffect(() => {
    let timer: number | undefined;
    let stopped = false;
    async function look() {
      try {
        const latest = await getProgress(id);
        if (stopped) return;
        setJob(latest);
        if (latest.state !== "running") return;
      } catch (error) {
        if (stopped) return;
        // If WAPT stopped answering, keep trying. If it doesn't know this scan, it's an old one.
        if (!(error instanceof OfflineError)) return setJob(null);
      }
      timer = window.setTimeout(look, 700);
    }
    look();
    return () => {
      stopped = true;
      clearTimeout(timer);
    };
  }, [id]);

  if (job === undefined) return <Loading what="this scan" />;
  if (job?.state === "running") return <Progress job={job} />;
  if (job?.state === "refused" || job?.state === "crashed") {
    return (
      <Notice title={job.state === "refused" ? "This scan wasn't allowed" : "The scan stopped"} urgent>
        <p>{job.message}</p>
        <a className="button" href="#/">
          Back to your sites
        </a>
      </Notice>
    );
  }
  return <Results id={id} findingId={findingId} />;
}

function Progress({ job }: { job: Job }) {
  useTitle(`Scanning ${shortTarget(job.target)}`);
  return (
    <section className="guide" aria-labelledby="scan-title">
      <h1 id="scan-title">Scanning {shortTarget(job.target)}</h1>
      <progress value={job.step} max={job.total} aria-label="Scan progress" />
      <p role="status">{job.message}</p>
      <p className="fine">WAPT sends only a few requests a second, so this can take a minute.</p>
    </section>
  );
}

function Results({ id, findingId }: { id: string; findingId: string | undefined }) {
  const [loaded, reload] = useLoad(() => getResult(id), id);
  const narrow = useMedia("(max-width: 60rem)");
  const listPosition = useRef(0);
  const result = loaded.state === "ready" ? loaded.data : null;
  const chosen = result?.findings.find((finding) => finding.id === findingId);
  useTitle(chosen?.title ?? (result ? shortTarget(result.scan.target) : "Scan"));

  // On a phone the detail replaces the list. Coming back returns to the same spot in it.
  const showDetailOnly = narrow && chosen !== undefined;
  useEffect(() => {
    if (!showDetailOnly) return;
    scrollTo(0, 0);
    document.getElementById("finding-title")?.focus({ preventScroll: true });
    return () => scrollTo(0, listPosition.current);
  }, [showDetailOnly]);
  useEffect(() => {
    if (showDetailOnly) return;
    const remember = () => {
      listPosition.current = scrollY;
    };
    addEventListener("scroll", remember, { passive: true });
    return () => removeEventListener("scroll", remember);
  }, [showDetailOnly]);

  if (loaded.state === "loading") return <Loading what="the results" />;
  if (loaded.state === "error" || !result) {
    return <Failed message={loaded.state === "error" ? loaded.message : ""} again={reload} />;
  }
  if (showDetailOnly) {
    return (
      <>
        <a className="back" href={`#/scan/${id}`}>
          Back to all findings
        </a>
        <FindingDetail finding={chosen} />
      </>
    );
  }
  return (
    <>
      <Summary result={result} />
      <FirstFixes result={result} />
      {result.findings.length > 0 && <Findings result={result} selectedId={findingId} />}
      <Checks result={result} />
    </>
  );
}

/** The highway sign: where you are on the left, and how much of each severity on the right. */
function Summary({ result }: { result: Result }) {
  const { scan, summary } = result;
  return (
    <>
      <section className="guide summary" aria-labelledby="summary-title">
        <div>
          <h1 id="summary-title">{shortTarget(scan.target)}</h1>
          <p className="lead">{verdict(result)}</p>
          <p className="fine">
            Scanned {when(scan.started_at)}. <a href={`/reports/${scan.id}`}>Open the saved report</a>
          </p>
        </div>
        {scan.status !== "failed" && (
          <dl>
            {SEVERITIES.map((severity) => (
              <div key={severity} className={summary.by_severity[severity] === 0 ? "zero" : undefined}>
                <dt>{capital(severity)}</dt>
                <dd>{summary.by_severity[severity]}</dd>
              </div>
            ))}
          </dl>
        )}
      </section>
      {scan.error && (
        <Notice title="Why it couldn't be checked">
          <p>{scan.error}</p>
        </Notice>
      )}
      {scan.status === "incomplete" && (
        <Notice title="Some things couldn't be checked">
          <p>
            Those aren't passes. The list under{" "}
            <button className="link" onClick={() => document.getElementById("checks")?.scrollIntoView()}>
              What was checked
            </button>{" "}
            says which ones and why.
          </p>
        </Notice>
      )}
    </>
  );
}

function FirstFixes({ result }: { result: Result }) {
  const fixes = result.summary.top_fixes.flatMap((id) => result.findings.find((finding) => finding.id === id) ?? []);
  if (fixes.length === 0) return null;
  return (
    <section aria-labelledby="first-title">
      <h2 id="first-title">{fixes.length === 1 ? "Fix this first" : `Fix these ${fixes.length} first`}</h2>
      <ol className="first">
        {fixes.map((finding) => (
          <li key={finding.id}>
            <a href={`#/scan/${result.scan.id}/${finding.id}`}>
              <Sign severity={finding.severity} />
              <strong>{finding.title}</strong>
              <span>{finding.fix.split("\n")[0]}</span>
            </a>
          </li>
        ))}
      </ol>
    </section>
  );
}
