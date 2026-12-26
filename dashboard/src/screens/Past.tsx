import { useState } from "react";
import { remove, scanAgain } from "../actions";
import { connection } from "../api";
import { Bar, Copy, Level } from "../parts/basics";
import { Slide } from "../parts/Slide";
import type { Page } from "../router";
import { found, kindOf, when } from "../text";
import { SEVERITIES, type PastScan } from "../types";

function outcome({ scan, summary }: PastScan) {
  if (scan.status === "failed") return "Couldn't be checked";
  if (summary.total > 0) return found(scan.mode, summary.total);
  return summary.clear ? "No problems found" : "Partly checked, with no problems found in that part";
}

/** Every scan, grouped by site, newest first, so it's easy to see a site getting better. */
export function Past({ page, gliding }: { page: Extract<Page, { screen: "past" }>; gliding: string | null }) {
  const groups = new Map<string, PastScan[]>();
  for (const item of page.scans) groups.set(item.site, [...(groups.get(item.site) ?? []), item]);
  return (
    <div className="past">
      <div className="head">
        <div>
          <h1 tabIndex={-1}>Past scans</h1>
          <p>{groups.size ? "Pick one to open its results." : "Nothing here yet. Your next scan will show up in this list."}</p>
        </div>
        {groups.size === 0 && (
          <a className="go" href="#/">
            New scan
          </a>
        )}
      </div>
      {page.running && (
        <p className="since">
          A scan of {page.running.site} is running. <a href={`#/scan/${page.running.id}`}>Watch it</a>
        </p>
      )}
      <Slide className="groups" order={page.scans.map(({ scan }) => scan.id).join()}>
        {[...groups].map(([site, scans]) => (
          <Group key={site} site={site} scans={scans} gliding={gliding === site} />
        ))}
      </Slide>
      {page.scans.some(({ scan }) => scan.mode === "source") && (
        <p className="soft">
          Source code is scanned from a terminal window, not from here: <Copy text={connection.session?.commands.source ?? "wapt source path/to/project"} />
        </p>
      )}
    </div>
  );
}

function Group({ site, scans, gliding }: { site: string; scans: PastScan[]; gliding: boolean }) {
  const most = Math.max(...scans.map(({ summary }) => summary.total));
  const latest = scans[0]!;
  return (
    <li data-row={site}>
      <div className="grouphead">
        <h2 className={gliding ? "site gliding" : "site"}>{site}</h2>
        {latest.can_scan_again && (
          <button className="quiet" onClick={() => void scanAgain(latest.scan.target, latest.scan.kind ?? "standard")} aria-label={`Scan ${site} again`}>
            Scan again
          </button>
        )}
      </div>
      <ul>
        {scans.map((item) => (
          <PastRow key={item.scan.id} item={item} most={most} />
        ))}
      </ul>
    </li>
  );
}

function PastRow({ item, most }: { item: PastScan; most: number }) {
  const { scan, summary, site } = item;
  const [leaving, setLeaving] = useState(false);
  const worst = SEVERITIES.find((name) => summary.by_severity[name] > 0);
  return (
    <li data-row={scan.id}>
      <a className="to" href={`#/scan/${scan.id}`}>
        <span>
          <strong>{when(scan.started_at)}</strong>
          <small>{kindOf(scan)}</small>
        </span>
        <span>
          {outcome(item)}
          {worst && (
            <small>
              worst is <Level severity={worst} />
            </small>
          )}
        </span>
        <Bar counts={summary.by_severity} most={most} />
      </a>
      <button
        className="quiet"
        disabled={leaving}
        aria-label={`Delete the ${site} scan from ${when(scan.started_at)}`}
        onClick={() => {
          setLeaving(true);
          void remove(item).finally(() => setLeaving(false));
        }}
      >
        Delete
      </button>
    </li>
  );
}
