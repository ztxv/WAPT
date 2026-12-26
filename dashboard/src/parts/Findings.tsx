import { useLayoutEffect, useRef, useState, type KeyboardEvent, type ReactNode } from "react";
import { router, type Filter } from "../router";
import { capital, pathOf } from "../text";
import { checkAgain } from "../api";
import { promptFor } from "../prompt";
import { ease, speed } from "../theme";
import type { ComparedFinding, Finding, Recheck } from "../types";
import { CopyButton, Level, Look } from "./basics";
import { Slide } from "./Slide";

const TABS = [
  { id: "fix", title: "How to fix it" },
  { id: "evidence", title: "Evidence" },
  { id: "why", title: "Why it matters" },
] as const;
type Tab = (typeof TABS)[number]["id"];

const CONFIDENCE = {
  high: "WAPT saw direct proof.",
  medium: "The evidence is strong, but part of it relies on names or common patterns.",
  low: "This looks like a problem, but a person has to check it.",
};

/** One line per finding, all closed at first. Only one is open at a time. `scan` is set if one can be checked again. */
export function FindingRows({ findings, filter, scan }: { findings: (Finding | ComparedFinding)[]; filter: Filter; scan: string | null }) {
  const toggle = (id: string) => {
    if (filter.open === id) router.pick("open", { ...filter, open: undefined }, "drop");
    else router.pick("open", { ...filter, open: id }, filter.open ? "swap" : "add");
  };
  return (
    <Slide className="rows" order={findings.map(({ id }) => id).join()}>
      {findings.map((finding) => (
        <Row key={finding.id} finding={finding} scan={scan} open={filter.open === finding.id} toggle={() => toggle(finding.id)} />
      ))}
    </Slide>
  );
}

type Answer = "busy" | Recheck | { state: "failed"; why: string };

function Row({ finding, scan, open, toggle }: { finding: Finding | ComparedFinding; scan: string | null; open: boolean; toggle: () => void }) {
  const [answer, setAnswer] = useState<Answer | null>(null); // here, so it's still there after a look at another tab
  const check = async (scan: string) => {
    setAnswer("busy");
    setAnswer(await checkAgain(scan, finding.id).catch((error: Error) => ({ state: "failed" as const, why: error.message })));
  };
  const act = <Act finding={finding} answer={answer} {...(scan && { check: () => void check(scan) })} />;
  const [wasOpen, setWasOpen] = useState(open);
  const [filled, setFilled] = useState(open);
  const [tab, setTab] = useState<Tab>("fix");
  if (open !== wasOpen) {
    setWasOpen(open);
    if (open) {
      setFilled(true); // and stays that way, so there is something to see while it closes
      setTab("fix");
    }
  }
  const reason = "reason" in finding ? finding.reason : null;
  return (
    <li data-row={finding.id} className={open ? "open" : undefined}>
      <button className="row" aria-expanded={open} aria-controls={`more-${finding.id}`} onClick={toggle}>
        <Level severity={finding.severity} />
        <strong>
          {finding.title} <Look finding={finding} />
        </strong>
        <code>{pathOf(finding.location)}</code>
      </button>
      <div className="grow" id={`more-${finding.id}`}>
        <div>
          {filled && (
            <div className="inside">
              {reason && <p className="reason">{reason}</p>}
              <Tabs finding={finding} act={act} tab={tab} pick={setTab} open={open} />
            </div>
          )}
        </div>
      </div>
    </li>
  );
}

function Tabs({ finding, act, tab, pick, open }: { finding: Finding; act: ReactNode; tab: Tab; pick: (tab: Tab) => void; open: boolean }) {
  const bar = useRef<HTMLDivElement>(null);
  const clip = useRef<HTMLDivElement>(null);
  const [leaving, setLeaving] = useState<Tab | null>(null);
  const height = useRef(0);
  const place = (id: Tab) => TABS.findIndex((entry) => entry.id === id);

  const choose = (next: Tab) => {
    if (next === tab) return;
    height.current = clip.current!.offsetHeight;
    setLeaving(tab);
    pick(next);
  };

  // The line under the picked tab.
  useLayoutEffect(() => {
    const line = () => {
      const picked = bar.current?.querySelector<HTMLElement>("[aria-selected=true]");
      bar.current?.style.setProperty("--line-x", `${picked?.offsetLeft ?? 0}px`);
      bar.current?.style.setProperty("--line-w", `${picked?.offsetWidth ?? 0}`);
    };
    line();
    const sizes = new ResizeObserver(line);
    sizes.observe(bar.current!);
    return () => sizes.disconnect();
  }, [tab, open]);

  // The new text slides in from the side of its tab, and the box changes height with it.
  useLayoutEffect(() => {
    const [now, old] = [clip.current!.querySelector(".pane.now"), clip.current!.querySelector(".pane.old")];
    const time = speed("quick");
    if (!leaving || !old || !now || !time) return setLeaving(null);
    const side = Math.sign(place(tab) - place(leaving)) * 1.75;
    const easing = ease();
    const moves = [
      clip.current!.animate([{ height: `${height.current}px` }, { height: `${(now as HTMLElement).offsetHeight}px` }], { duration: time, easing }),
      now.animate([{ opacity: 0, transform: `translateX(${side}rem)` }, {}], { duration: time, easing }),
      old.animate([{}, { opacity: 0, transform: `translateX(${-side}rem)` }], { duration: speed("fade"), fill: "forwards" }),
    ];
    let current = true;
    moves[0]!.finished.then(() => current && setLeaving(null), () => undefined);
    return () => {
      current = false;
      moves.forEach((move) => move.cancel());
    };
  }, [tab, leaving]);

  const keys = (event: KeyboardEvent) => {
    const step = { ArrowRight: 1, ArrowLeft: -1, Home: -place(tab), End: TABS.length - 1 - place(tab) }[event.key];
    if (step === undefined) return;
    event.preventDefault();
    const next = TABS[(place(tab) + step + TABS.length) % TABS.length]!;
    choose(next.id);
    bar.current!.querySelector<HTMLElement>(`[data-tab=${next.id}]`)!.focus();
  };

  return (
    <>
      <div ref={bar} className="tabs" role="tablist" aria-label={finding.title} onKeyDown={keys}>
        {TABS.map(({ id, title }) => (
          <button
            key={id}
            role="tab"
            data-tab={id}
            id={`${finding.id}-${id}`}
            aria-selected={tab === id}
            aria-controls={`pane-${finding.id}`}
            tabIndex={tab === id ? 0 : -1}
            onClick={() => choose(id)}
          >
            {title}
          </button>
        ))}
      </div>
      <div ref={clip} className="clip">
        <div key={tab} className="pane now" role="tabpanel" id={`pane-${finding.id}`} aria-labelledby={`${finding.id}-${tab}`}>
          <Pane finding={finding} act={act} tab={tab} />
        </div>
        {leaving && leaving !== tab && (
          <div key={`old-${leaving}`} className="pane old" aria-hidden="true" inert>
            <Pane finding={finding} act={act} tab={leaving} />
          </div>
        )}
      </div>
    </>
  );
}

/** Everything here can include text from the scanned site. React escapes all of it. */
function Pane({ finding, act, tab }: { finding: Finding; act: ReactNode; tab: Tab }) {
  if (tab === "fix") {
    return (
      <>
        <Fix text={finding.fix} />
        {act}
      </>
    );
  }
  if (tab === "evidence") {
    return (
      <dl>
        {[{ label: "Where", value: finding.location }, ...finding.evidence].map(({ label, value }) => (
          <div key={label}>
            <dt>{label}</dt>
            <dd>
              <pre>{value}</pre>
            </dd>
          </div>
        ))}
      </dl>
    );
  }
  return (
    <>
      <p>{finding.what}</p>
      <p>{finding.why}</p>
      <p>
        <b>{capital(finding.confidence)} confidence.</b> {CONFIDENCE[finding.confidence]}
      </p>
      <p>
        <b>Read more:</b>
      </p>
      <ul>
        {finding.references.map((reference) => (
          <li key={reference.id}>
            <a href={reference.url} target="_blank" rel="noreferrer">
              {reference.id}: {reference.title}
            </a>
          </li>
        ))}
      </ul>
      <p className="soft">Rule {finding.rule_id}</p>
    </>
  );
}

/** Hand the problem to a coding assistant, and see afterwards if it's really gone. */
function Act({ finding, answer, check }: { finding: Finding; answer: Answer | null; check?: () => void }) {
  const busy = answer === "busy";
  return (
    <div className="act">
      <p className="choices">
        <CopyButton title="Copy prompt" text={promptFor(finding)} />
        {check && (
          <button type="button" className="quiet" disabled={busy} onClick={check}>
            {busy ? "Checking" : "Check again"}
          </button>
        )}
      </p>
      <p className="soft">
        Paste the prompt into Claude, Codex or another coding assistant.{check && " When the fix is live, check again to see if it worked."}
      </p>
      <div role="status">{answer && !busy && <Answered answer={answer} />}</div>
    </div>
  );
}

function Answered({ answer }: { answer: Exclude<Answer, "busy"> }) {
  if (answer.state === "failed") return <p className="reason">That didn't work. {answer.why}</p>;
  if (answer.state === "unknown") return <p className="reason"><b>WAPT can't tell.</b> {answer.why}</p>;
  if (answer.state === "still_there") {
    return <p className="reason"><b>Still there.</b> If you just fixed it, make sure the new version is live.</p>;
  }
  return (
    <p className="reason">
      <b>Fixed.</b>{" "}
      {answer.also.length > 0 ? `But the same check now found something else: ${answer.also.join(", ")}. ` : ""}
      This list still shows the earlier scan. Scan again to bring it up to date.
    </p>
  );
}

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
      <p>
        <b>{summary}</b>
      </p>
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
