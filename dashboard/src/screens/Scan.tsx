import { Fragment, useEffect, useRef } from "react";
import { download, explain, scanAgain } from "../actions";
import { connection, getProgress, OfflineError } from "../api";
import { BackArrow, Bar, Copy, Notice, Swatch } from "../parts/basics";
import { Checks, goToChecks } from "../parts/Checks";
import { EyeView } from "../parts/EyeView";
import { AboutSite } from "../parts/AboutSite";
import { FindingRows } from "../parts/Findings";
import { load, router, type Filter, type Page, type Route } from "../router";
import { bySeverity, capital, count, found, isThisComputer, kindOf, noFindings, statusWords, unsure, verdict, when } from "../text";
import { CHANGES, SEVERITIES, type Change, type Comparison, type Finding, type Job, type Result, type Severity } from "../types";

type ScanPage = Extract<Page, { screen: "scan" }>;
type ScanRoute = Extract<Route, { screen: "scan" }>;

const CHANGE_WORDS: Record<Change, string> = {
  fixed: "fixed",
  new: "new",
  still_there: "still there",
  not_checked: "not checked this time",
};

/** Follow a running scan, and switch to its results when it's done. */
function useProgress(page: ScanPage, id: string) {
  const running = page.job?.state === "running";
  const latest = useRef(page);
  latest.current = page;
  useEffect(() => {
    if (!running) return;
    let timer: number | undefined;
    let stopped = false;
    async function look() {
      try {
        const job = await getProgress(id);
        if (stopped) return;
        const next = job.state === "finished" ? await load({ screen: "scan", id }) : { ...latest.current, job };
        if (stopped) return;
        router.replace(latest.current, next);
        if (job.state !== "running") return;
      } catch (error) {
        if (!(error instanceof OfflineError)) return;
      }
      if (!stopped) timer = window.setTimeout(look, 200);
    }
    void look();
    return () => {
      stopped = true;
      clearTimeout(timer);
    };
  }, [id, running]);
}

/** One scan: its checks while it runs, then its results. The eye is the same one the whole time. */
export function Scan({ page, route }: { page: ScanPage; route: ScanRoute }) {
  const { job, result, site } = page;
  const { severity, area, change, open } = route;
  const filter: Filter = { severity, area, change, open };
  const list = useRef<HTMLDivElement>(null);
  useProgress(page, route.id);

  const running = job?.state === "running";
  const failed = result?.scan.status === "failed";
  const comparison = page.changes.comparison;
  // Fixed and not checked problems are only in the comparison, because this scan doesn't have them.
  const all: Finding[] = (change && comparison?.[change]) || result?.findings || [];
  const inArea = all.filter((finding) => !area || finding.check === area);
  const shown = inArea.filter((finding) => !severity || finding.severity === severity);

  const pick = (next: Filter) => {
    const now = { severity, area, change, ...next, open: undefined };
    const had = severity || area || change;
    const has = now.severity || now.area || now.change;
    router.pick("filter", now, !has ? "drop" : had ? "swap" : "add");
    // On a narrow screen the list is below the filters, so bring it into view.
    if (has && list.current && !matchMedia("(min-width: 62.01rem)").matches) {
      const calm = matchMedia("(prefers-reduced-motion: reduce)").matches;
      list.current.scrollIntoView({ behavior: calm ? "auto" : "smooth" });
    }
  };
  const pickSeverity = (name: Severity) => pick({ severity: severity === name ? undefined : name });

  const areas = result
    ? result.checks.map((check) => ({
        ...check,
        words: statusWords(check),
        counts: bySeverity(all.filter((finding) => finding.check === check.id)),
      }))
    : (job?.checks ?? []).map(({ id, title, state, result }) => ({
        id,
        title,
        words: result?.words ?? (state === "checking" ? "Checking" : "Waiting"),
        counts: result?.by_severity ?? noFindings(),
      }));
  const counts = result ? bySeverity(inArea) : noFindings();
  if (!result) for (const each of areas) for (const name of SEVERITIES) counts[name] += each.counts[name];
  const total = SEVERITIES.reduce((sum, name) => sum + counts[name], 0);
  const most = Math.max(1, ...areas.map((each) => SEVERITIES.reduce((sum, name) => sum + each.counts[name], 0)));

  const done = job?.checks.filter((check) => check.state === "done").length ?? 0;
  const mode = result?.scan.mode ?? "web";
  // While a scan runs, the eye opens a bit further with every check that finishes.
  const openness = result ? (failed ? 0 : 1) : running ? done / Math.max(1, job.checks.length) : 0;
  const amount = severity ? `${found(mode, counts[severity])}, ${severity}` : found(mode, total);

  const again = result && page.canScanAgain && (
    <button className="go" onClick={() => void scanAgain(result.scan.target, result.scan.kind ?? "standard")}>
      Scan again
    </button>
  );
  return (
    <div className="board">
      <aside className="side" aria-label="Summary">
        <EyeView
          open={openness}
          counts={counts}
          picked={severity}
          plain={!!result && total === 0}
          {...(openness > 0 && { label: amount })}
          {...(result && total > 0 && { onPick: pickSeverity })}
        />
        {!failed && (
          <>
            <ul className="key" aria-label="By severity">
              {SEVERITIES.map((name) => (
                <li key={name}>
                  <button aria-pressed={severity === name} disabled={!result || (counts[name] === 0 && severity !== name)} onClick={() => pickSeverity(name)}>
                    <Swatch severity={name} />
                    {capital(name)}
                    <b>{counts[name]}</b>
                  </button>
                </li>
              ))}
            </ul>
            <h2>Where they are</h2>
            <ul className="areas">
              {areas.map(({ id, title, words, counts }) => {
                const here = SEVERITIES.reduce((sum, name) => sum + counts[name], 0);
                return (
                  <li key={id}>
                    {here > 0 ? (
                      <button aria-pressed={area === id} disabled={!result} onClick={() => pick({ area: area === id ? undefined : id })}>
                        <span>{title}</span>
                        <Bar counts={counts} most={most} />
                        <b>{here}</b>
                      </button>
                    ) : (
                      <button disabled={!result} onClick={() => goToChecks(id)}>
                        <span>{title}</span>
                        <em>{words}</em>
                      </button>
                    )}
                  </li>
                );
              })}
            </ul>
          </>
        )}
      </aside>

      <div className="right">
        <div className="head">
          <div>
            <a className="back" href="#/past">
              <BackArrow />
              Past scans
            </a>
            <h1 className="site gliding" tabIndex={-1}>
              {site}
            </h1>
            {result ? (
              <p>
                {kindOf(result.scan)}, {when(result.scan.started_at)}.{" "}
                <button className="link" onClick={() => void download(result.scan.id)}>
                  Download report
                </button>
              </p>
            ) : (
              <p>{capital(job?.kind ?? "standard")} scan</p>
            )}
          </div>
          {again}
          {running && (
            <button className="go" disabled>
              Scanning
            </button>
          )}
        </div>

        <div className="list" ref={list}>
          {running && <Checking job={job} />}
          {job && !running && <NotRun job={job} />}
          {result && failed && <CouldNotRead result={result} />}
          {result && !failed && (
            <>
              <Since comparison={comparison} why={page.changes.why} picked={change} pick={(next) => pick({ change: change === next ? undefined : next })} />
              {result.site_info && <AboutSite info={result.site_info} />}
              {(result.findings.length > 0 || change) && (
                <Listing filter={filter} shown={shown} result={result} scan={again && change !== "fixed" && change !== "not_checked" ? route.id : null} clear={() => pick({ severity: undefined, area: undefined, change: undefined })} />
              )}
              {result.findings.length === 0 && !change && <p className="verdict">{verdict(result)}</p>}
              <Checks result={result} />
            </>
          )}
        </div>
      </div>
    </div>
  );
}

function Listing({ filter, shown, result, scan, clear }: { filter: Filter; shown: Finding[]; result: Result; scan: string | null; clear: () => void }) {
  const { severity, area, change } = filter;
  const names = [
    change && capital(CHANGE_WORDS[change]),
    severity && capital(severity),
    area && result.checks.find((check) => check.id === area)?.title,
  ].filter(Boolean);
  const some = unsure(result.checks).length;
  return (
    <section className="found" aria-labelledby="list-title">
      <div className="listhead">
        <h2 id="list-title" aria-live="polite">
          {names.length ? `${names.join(", ")}: ${shown.length}` : "Everything found, worst first"}
        </h2>
        {names.length > 0 ? (
          <button className="link" onClick={clear}>
            Show all
          </button>
        ) : (
          <button className="link" onClick={() => goToChecks()}>
            {some ? `${count(some, "check")} didn't see everything` : "What was checked"}
          </button>
        )}
      </div>
      <FindingRows findings={shown} filter={filter} scan={scan} />
      {shown.length === 0 && <p className="nothing">Nothing here. Pick something else, or show all.</p>}
    </section>
  );
}

/** What changed since the scan of this site before this one. */
function Since({ comparison, why, picked, pick }: { comparison: Comparison | null; why: string | null; picked: Change | undefined; pick: (change: Change) => void }) {
  if (!comparison) return why ? <p className="since">This can't be compared with the scan before it. {why}</p> : null;
  const { summary, older, notes } = comparison;
  const groups = CHANGES.filter((name) => name !== "not_checked" || summary.not_checked > 0);
  return (
    <section className="since" aria-label="What changed">
      <p>
        Since {when(older.started_at)}:{" "}
        {groups.map((name, index) => (
          <Fragment key={name}>
            {index > 0 && ", "}
            <button aria-pressed={picked === name} disabled={!summary[name] && picked !== name} onClick={() => pick(name)}>
              <b>{summary[name]}</b> {CHANGE_WORDS[name]}
            </button>
          </Fragment>
        ))}
      </p>
      {summary.new > 0 && notes.map((note) => <p key={note}>{note}</p>)}
    </section>
  );
}

/** Each check goes from waiting, to checking, to its result, as it really happens. */
function Checking({ job }: { job: Job }) {
  const busy = job.checks.some((check) => check.state === "checking");
  return (
    <section aria-labelledby="checking">
      <div className="listhead">
        <h2 id="checking">Checking now</h2>
      </div>
      <ul className="run">
        {/* Before the checks start, WAPT makes sure the site is yours and reads its pages. */}
        <li className={busy || job.checks.every((check) => check.state !== "waiting") ? "done" : "now"}>
          Getting ready
          <span>{busy || job.checks.every((check) => check.state !== "waiting") ? "Done" : job.message}</span>
        </li>
        {job.checks.map(({ id, title, state, result }) => {
          const n = result ? SEVERITIES.reduce((sum, name) => sum + result.by_severity[name], 0) : 0;
          return (
            <li key={id} className={state === "done" ? "done" : state === "checking" ? "now" : undefined}>
              {title}
              <span>{result ? (n ? `${n} found` : result.words) : state === "checking" ? "Checking" : "Waiting"}</span>
            </li>
          );
        })}
      </ul>
      <p className="sr" role="status">
        {job.message}
      </p>
    </section>
  );
}

/** The scan was refused, or WAPT itself went wrong. */
function NotRun({ job }: { job: Job }) {
  const refused = job.state === "refused";
  return (
    <Notice title={refused ? "This scan wasn't allowed" : "The scan stopped"} urgent>
      <p>{job.message}</p>
      <p>
        {job.reason === "not_proven" ? (
          <button className="go" onClick={() => explain(job.target)}>
            Show how to prove it's yours
          </button>
        ) : (
          <button className="go" onClick={() => void scanAgain(job.target, job.kind)}>
            Try again
          </button>
        )}
      </p>
    </Notice>
  );
}

function CouldNotRead({ result }: { result: Result }) {
  const { target, error } = result.scan;
  const port = Number(/^https?:\/\/localhost:(\d+)/.exec(target)?.[1]);
  const demo = port >= 8901 && port <= 8904;
  return (
    <Notice title="WAPT couldn't read this site">
      <p>{verdict(result)}</p>
      {error && <p>{error}</p>}
      {demo ? (
        <>
          <p>This is WAPT's practice app, which only runs when you ask for it. Start it in another terminal window, then scan it again:</p>
          <Copy text={connection.session?.commands.demo ?? "wapt demo --serve"} />
        </>
      ) : isThisComputer(target) ? (
        <p>Start your app and check that this address opens in your browser. Then scan it again.</p>
      ) : (
        <p>Check that this address opens in your browser. Then scan it again.</p>
      )}
    </Notice>
  );
}
