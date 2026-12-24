import { useEffect, useState, type FormEvent } from "react";
import { getScans, getScope, startScan } from "../api";
import { Failed, Loading, Notice, Sign } from "../parts/basics";
import { useLoad, useTitle } from "../hooks";
import { found, shortTarget, when, worst } from "../text";
import type { Job, PastScan, Site } from "../types";

export function Home() {
  useTitle("");
  const [scope, reloadScope] = useLoad(getScope, "scope");
  const [scans, reloadScans] = useLoad(getScans, "scans");
  const running = scans.state === "ready" ? scans.data.running : null;
  useEffect(() => {
    if (!running) return;
    const timer = setInterval(() => reloadScans("quietly"), 2_000);
    return () => clearInterval(timer);
  }, [running, reloadScans]);
  return (
    <>
      {scope.state === "loading" && <Loading what="your sites" />}
      {scope.state === "error" && <Failed message={scope.message} again={reloadScope} />}
      {scope.state === "ready" && (
        <StartScan sites={scope.data.sites} file={scope.data.file} running={running} />
      )}
      <section aria-labelledby="past-title">
        <h2 id="past-title">Past scans</h2>
        {scans.state === "loading" && <Loading what="past scans" />}
        {scans.state === "error" && <Failed message={scans.message} again={reloadScans} />}
        {scans.state === "ready" && <PastScans scans={scans.data.scans} />}
      </section>
    </>
  );
}

function StartScan({ sites, file, running }: { sites: Site[]; file: string; running: Job | null }) {
  const [host, setHost] = useState(sites[0]?.host);
  const [port, setPort] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const site = sites.find((entry) => entry.host === host);

  if (!site) {
    return (
      <Notice title="No sites to scan yet">
        <p>WAPT only scans sites listed in your scope file. Add one you own by hand, then reload this page:</p>
        <pre>{file}</pre>
      </Notice>
    );
  }

  const askForPort = site.local && !site.url;

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (!site) return;
    setBusy(true);
    setError("");
    const written = site.host.includes(":") ? `[${site.host}]` : site.host;
    try {
      const job = await startScan(site.url ?? (site.local ? `http://${written}:${port}/` : `https://${written}/`));
      location.hash = `#/scan/${job.id}`;
    } catch (problem) {
      setError((problem as Error).message);
      setBusy(false);
    }
  }

  return (
    <form className="guide" onSubmit={submit} aria-labelledby="start-title">
      <h1 id="start-title">Check a site</h1>
      <fieldset>
        <legend>Sites in your scope file</legend>
        {sites.map((entry) => (
          <label key={entry.host} className="choice">
            <input type="radio" name="site" checked={entry.host === host} onChange={() => setHost(entry.host)} />
            <span>
              {entry.name} {entry.name !== entry.host && <small>{shortTarget(entry.url ?? entry.host)}</small>}
            </span>
          </label>
        ))}
      </fieldset>
      <div className="go">
        {askForPort && (
          <label className="port">
            <span>
              Port your app runs on <small>the number after localhost:</small>
            </span>
            <input
              value={port}
              onChange={(event) => setPort(event.target.value.replace(/\D/g, "").slice(0, 5))}
              inputMode="numeric"
              placeholder="3000"
              required
            />
          </label>
        )}
        <button disabled={busy || running !== null}>{busy ? "Starting" : "Start scan"}</button>
      </div>
      {error && (
        <p className="refusal" role="alert">
          {error}
        </p>
      )}
      {running && (
        <p>
          A scan of {shortTarget(running.target)} is running. <a href={`#/scan/${running.id}`}>See how far it is</a>
        </p>
      )}
      <p className="fine">
        WAPT only reads public pages, slowly, and changes nothing. To add a site, edit <code>{file}</code> by hand.
      </p>
    </form>
  );
}

function PastScans({ scans }: { scans: PastScan[] }) {
  if (scans.length === 0) {
    return (
      <div className="empty">
        <p className="lead">No scans yet. Your first one will show up here.</p>
        <p>To try WAPT on something safe, start the demo app in another window, then scan port 8901:</p>
        <pre>python -m wapt demo --serve</pre>
      </div>
    );
  }
  return (
    <ul className="rows past">
      {scans.map((item) => {
        const severity = worst(item);
        const { scan } = item;
        return (
          <li key={scan.id}>
            <a href={`#/scan/${scan.id}`}>
              {scan.status === "failed" ? (
                <span className="sign none">Couldn't check</span>
              ) : severity ? (
                <Sign severity={severity} />
              ) : item.summary.clear ? (
                <span className="sign clear">Clear</span>
              ) : (
                <span className="sign none">Partly checked</span>
              )}
              <span>
                <strong>{shortTarget(scan.target)}</strong>
                <small>
                  {scan.status === "failed" ? "The site couldn't be reached" : found(item)}
                  {scan.status === "incomplete" && ", and some checks couldn't finish"}
                </small>
              </span>
              <time dateTime={scan.started_at}>{when(scan.started_at)}</time>
            </a>
          </li>
        );
      })}
    </ul>
  );
}
