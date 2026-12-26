import { useEffect, useRef, useState, type FormEvent } from "react";
import { draft, start } from "../actions";
import { addSite, checkSite, connection, getProof, RefusedError, removeSite, type Verification } from "../api";
import { Copy, Notice } from "../parts/basics";
import { EyeView } from "../parts/EyeView";
import { KindChoice } from "../parts/KindChoice";
import { router, type Page } from "../router";
import { noFindings } from "../text";
import type { KindId, Proof, Site } from "../types";

/** What the space under the address box says, if anything. */
type Verified = Extract<Verification, { state: "verified" }>;
type Answer =
  | { kind: "proof"; proof: Proof }
  | { kind: "no"; title: string; text: string }
  | { kind: "verified"; host: string; result: Verified };

const NEXT_STEPS: Record<string, string> = {
  busy: "The scan can't start yet",
  not_allowed: "WAPT can't scan that address",
  other: "That didn't work",
};

const hostOf = (address: string) => {
  try {
    return new URL(address.includes("://") ? address : `https://${address}`).hostname;
  } catch {
    return address;
  }
};
const addressOf = (site: Site) => site.url ?? (site.local ? `http://${site.host}` : `https://${site.host}/`);

/** The home screen: one address, how far to look, and what to do if the site isn't proven yet. */
export function NewScan({ page }: { page: Extract<Page, { screen: "new" }> }) {
  const [address, setAddress] = useState(draft.address);
  const [kind, setKind] = useState<KindId>(page.settings.usual_scan);
  const [answer, setAnswer] = useState<Answer | null>(null);
  const [busy, setBusy] = useState(false);
  const [peeking, setPeeking] = useState(false);
  const input = useRef<HTMLInputElement>(null);
  const button = useRef<HTMLButtonElement>(null);

  const type = (text: string) => {
    draft.address = text;
    setAddress(text);
    setAnswer(null);
  };
  const refuse = (error: unknown) => {
    const reason = error instanceof RefusedError ? error.reason : "other";
    setAnswer({ kind: "no", title: NEXT_STEPS[reason] ?? NEXT_STEPS.other!, text: (error as Error).message });
  };

  /** Show how to prove a site is yours, and put it in the scope file first if it isn't there. */
  async function showProof(address: string, listed: boolean) {
    const proof = listed ? await getProof(hostOf(address)) : await addSite(address);
    setAnswer({ kind: "proof", proof });
    void router.refresh();
  }

  async function submit(event?: FormEvent) {
    event?.preventDefault();
    if (busy) return;
    const wanted = address.trim();
    if (!wanted) {
      setAnswer({ kind: "no", title: "Type an address first", text: "It looks like http://localhost:3000 or myapp.example.com." });
      return input.current?.focus();
    }
    setBusy(true);
    try {
      await start(wanted, kind);
    } catch (error) {
      const reason = error instanceof RefusedError ? error.reason : "";
      if (reason === "not_in_scope" || reason === "not_proven") await showProof(wanted, reason === "not_proven").catch(refuse);
      else refuse(error);
    } finally {
      setBusy(false);
    }
  }

  useEffect(() => {
    // Sent here from a scan that wasn't allowed.
    if (!draft.explain) return;
    draft.explain = false;
    showProof(draft.address, true)
      .catch(() => showProof(draft.address, false))
      .catch(refuse);
  }, []);

  const choose = (site: Site) => {
    type(addressOf(site));
    if (site.proven) {
      setAnswer(null);
      // "localhost" alone is rarely the whole address, so leave the cursor where the port goes.
      if (site.local) input.current?.focus();
      else button.current?.focus();
    } else void showProof(site.host, true).catch(refuse);
  };

  const proven = page.sites.filter((site) => site.proven);
  const waiting = page.sites.filter((site) => !site.proven);
  return (
    <div className="board">
      <aside className="side asleep">
        <EyeView open={peeking && !busy ? 0.16 : 0} counts={noFindings()} />
      </aside>
      <div className="right">
        <form className="form" noValidate onSubmit={(event) => void submit(event)}>
          <h1 tabIndex={-1}>New scan</h1>
          {page.running && (
            <p className="since">
              A scan of {page.running.site} is running. <a href={`#/scan/${page.running.id}`}>Watch it</a>
            </p>
          )}
          <div>
            <label htmlFor="address">Address of a site you own</label>
            <div className="field">
              <input
                id="address"
                ref={input}
                value={address}
                onChange={(event) => type(event.target.value)}
                inputMode="url"
                autoComplete="off"
                autoCapitalize="none"
                spellCheck={false}
                placeholder="http://localhost:3000"
                aria-describedby="address-hint"
              />
              <button
                ref={button}
                className="go"
                aria-busy={busy}
                onPointerEnter={() => setPeeking(true)}
                onPointerLeave={() => setPeeking(false)}
              >
                Start scan
              </button>
            </div>
            <p className="soft" id="address-hint">
              Apps on this computer work right away. A site that's online needs a quick proof that it's yours.
            </p>
            <div className={answer ? "grow open" : "grow"}>
              <div aria-live="polite">
                {answer?.kind === "proof" && (
                  <Prove
                    key={answer.proof.host}
                    proof={answer.proof}
                    proven={(result) => {
                      setAnswer({ kind: "verified", host: answer.proof.host, result });
                      void router.refresh();
                      button.current?.focus();
                    }}
                    removed={() => {
                      type("");
                      void router.refresh();
                      input.current?.focus();
                    }}
                  />
                )}
                {answer?.kind === "no" && (
                  <Notice title={answer.title}>
                    <p>{answer.text}</p>
                  </Notice>
                )}
                {answer?.kind === "verified" && (
                  <Notice title="Verified">
                    <p data-verification={answer.result.state}>
                      WAPT verified {answer.host} through {answer.result.how === "dns" ? "DNS" : "the file on your site"}.
                    </p>
                    <Copy text={answer.result.token} label="the verified token" />
                  </Notice>
                )}
              </div>
            </div>
            <Sites title="Your sites" sites={proven} choose={choose} />
            <Sites title="Not proven yet" sites={waiting} choose={choose} />
          </div>
          <KindChoice title="How far to look" kinds={page.settings.kinds} value={kind} onChange={setKind} />
          {page.scans.length === 0 && (
            <div>
              <h2>No app to scan yet?</h2>
              <p className="soft">
                Start WAPT's practice app in another terminal window. It has mistakes built in. Then scan http://localhost:8901.
              </p>
              <Copy text={connection.session?.commands.demo ?? "wapt demo --serve"} label="the command" />
            </div>
          )}
        </form>
      </div>
    </div>
  );
}

function Sites({ title, sites, choose }: { title: string; sites: Site[]; choose: (site: Site) => void }) {
  if (sites.length === 0) return null;
  return (
    <div className="sites" role="group" aria-label={title}>
      <span>{title}</span>
      {sites.map((site) => (
        <button key={site.host} type="button" onClick={() => choose(site)}>
          {site.host}
        </button>
      ))}
    </div>
  );
}

/** The two ways to prove a site is yours, with everything ready to copy. */
function Prove({ proof, proven, removed }: { proof: Proof; proven: (result: Verified) => void; removed: () => void }) {
  const [state, setState] = useState<"idle" | "checking" | "removing" | "local-override" | "timeout">("idle");
  const [problem, setProblem] = useState<string | null>(null);
  const active = useRef(true);
  useEffect(() => {
    active.current = true;
    return () => { active.current = false; };
  }, []);

  const busy = state === "checking" || state === "removing";
  const run = async (action: "checking" | "removing") => {
    if (busy) return;
    setState(action);
    setProblem(null);
    try {
      if (action === "removing") {
        await removeSite(proof.host);
        if (active.current) removed();
        return;
      }
      const result = await checkSite(proof.host);
      if (!active.current) return;
      if (result.state === "verified") proven(result);
      else setState(result.state);
    } catch (error) {
      if (!active.current) return;
      setState("idle");
      setProblem((error as Error).message);
    }
  };
  return (
    <section className="notice" aria-labelledby="prove">
      <h2 id="prove">First, prove {proof.host} is yours</h2>
      <p>WAPT won't scan it until one of these is in place. You only need one.</p>
      <ol>
        <li>
          <h3>Put a file on your site</h3>
          <dl>
            <dt>In your project, make this file</dt>
            <dd>
              <Copy text={`public${proof.file.path}`} label="the file name" />
            </dd>
            <dt>With this inside</dt>
            <dd>
              <Copy text={proof.file.text} label="what goes in the file" />
            </dd>
          </dl>
          <p>
            Then put your site online again. This address should show it: <code>{proof.file.address}</code>
          </p>
        </li>
        <li>
          <h3>Or add a DNS record where you manage your domain</h3>
          <dl>
            <dt>Type</dt>
            <dd>
              <code>{proof.dns.type}</code>
            </dd>
            <dt>Name</dt>
            <dd>
              <Copy text={proof.dns.name} label="the record's name" />
            </dd>
            <dt>Value</dt>
            <dd>
              <Copy text={proof.dns.value} label="the record's value" />
            </dd>
          </dl>
        </li>
      </ol>
      <p className="choices">
        <button type="button" className="go" disabled={busy} onClick={() => void run("checking")}>
          {state === "checking" ? "Looking for it" : "Check again"}
        </button>
        <button type="button" className="quiet" disabled={busy} onClick={() => void run("removing")}>
          Remove this site
        </button>
      </p>
      {state === "local-override" && (
        <p role="status" data-verification={state}>
          <strong>Local Override</strong> · The file returned 404. Verification is pending. Check again once the file is online.
        </p>
      )}
      {state === "timeout" && (
        <p role="status" data-verification={state}>
          The ownership check timed out. Check again when the connection improves.
        </p>
      )}
      {problem && (
        <p className="reason" role="alert">
          {problem}
        </p>
      )}
    </section>
  );
}
