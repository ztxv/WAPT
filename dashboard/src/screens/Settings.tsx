import { useRef, useState, type FormEvent } from "react";
import { connection, saveSettings } from "../api";
import { Choice } from "../parts/Choice";
import { Copy, Switch } from "../parts/basics";
import { KindChoice } from "../parts/KindChoice";
import { router, type Page } from "../router";
import { count } from "../text";
import { setLook, useLook, type Look } from "../theme";
import type { KindId, SettingsChanges } from "../types";

const LOOKS: { value: Look; text: string }[] = [
  { value: "system", text: "Match my computer" },
  { value: "light", text: "Light" },
  { value: "dark", text: "Dark" },
];

export function SettingsScreen({ page }: { page: Extract<Page, { screen: "settings" }> }) {
  const { settings } = page;
  const look = useLook();
  const [usual, setUsual] = useState<KindId>(settings.usual_scan);
  const [speed, setSpeed] = useState(settings.requests_per_second);
  const [on, setOn] = useState<Record<string, boolean>>(() => Object.fromEntries(settings.checks.map((check) => [check.id, check.on])));
  const [outside, setOutside] = useState(settings.outside_lookups);
  const [problem, setProblem] = useState<string | null>(null);
  const timer = useRef<number | undefined>(undefined);

  const shown = useRef(page);
  shown.current = page;
  /** True if it was saved. */
  const save = (changes: SettingsChanges) =>
    saveSettings(changes).then(
      (settings) => {
        setProblem(null);
        router.replace(shown.current, { screen: "settings", settings });
        return true;
      },
      (error: Error) => {
        setProblem(`That wasn't saved. ${error.message}`);
        return false;
      },
    );
  const slide = (value: number) => {
    setSpeed(value);
    clearTimeout(timer.current); // save where it stops, not every step on the way
    timer.current = window.setTimeout(() => void save({ requests_per_second: value }), 250);
  };
  const { slowest, fastest, scope_speed } = settings;
  return (
    <div className="settings">
      <h1 tabIndex={-1}>Settings</h1>
      {problem && (
        <p className="reason" role="alert">
          {problem}
        </p>
      )}
      <section>
        <Choice title="Appearance" options={LOOKS} value={look} onChange={(value, input) => setLook(value, input.parentElement!)} />
      </section>
      <section>
        <KindChoice
          title="Usual scan"
          kinds={settings.kinds}
          value={usual}
          onChange={(kind) => {
            setUsual(kind);
            void save({ usual_scan: kind });
          }}
        />
        <p className="soft">New scans start on this one. You can still change it each time.</p>
      </section>
      <section>
        <h2>What to check</h2>
        <p className="soft">For every scan. A light scan only does headers, cookies, HTTPS and open ports.</p>
        <ul className="switches">
          {settings.checks.map(({ id, title, text }) => (
            <li key={id}>
              <Switch
                title={title}
                text={text}
                on={on[id] ?? false}
                onChange={(value) => {
                  setOn((now) => ({ ...now, [id]: value }));
                  void save({ checks: { [id]: value } }).then((saved) => saved || setOn((now) => ({ ...now, [id]: !value })));
                }}
              />
            </li>
          ))}
        </ul>
      </section>
      <section>
        <SkipPages pages={settings.skip_pages} save={(skip_pages) => save({ skip_pages })} />
      </section>
      <section>
        <Switch
          title="Use outside lookups"
          text="Asks public services about your domain, so they see its name and address: rdap.org for when it expires, crt.sh for its subdomains, and Shodan for ports it has seen. While this is off, WAPT asks them nothing."
          on={outside}
          onChange={(value) => {
            setOutside(value);
            void save({ outside_lookups: value }).then((saved) => saved || setOutside(!value));
          }}
        />
      </section>
      <section>
        <h2 id="speed">Scan speed</h2>
        <div className="speed">
          <input
            type="range"
            min={slowest}
            max={fastest}
            value={speed}
            aria-labelledby="speed"
            aria-valuetext={`${count(speed, "request")} a second`}
            style={{ "--filled": `${((speed - slowest) / (fastest - slowest)) * 100}%` } as React.CSSProperties}
            onChange={(event) => slide(Number(event.target.value))}
          />
          <output>{count(speed, "request")} a second</output>
        </div>
        <p className="soft">
          Slower is gentler on the site. {fastest} is the most WAPT ever allows.
          {scope_speed !== null && scope_speed < speed && ` Your scope file allows ${scope_speed}, and the lower number wins.`}
        </p>
      </section>
      <section>
        <h2>Saved reports</h2>
        <p className="soft">Reports stay on this computer. Double-click index.html in this folder to see every report:</p>
        <Copy text={connection.session?.reports_folder ?? "scans"} label="the folder" />
      </section>
    </div>
  );
}

/** Pages WAPT never opens. The API tidies up what is typed, so the list always shows what it understood. */
function SkipPages({ pages, save }: { pages: string[]; save: (pages: string[]) => Promise<boolean> }) {
  const [typed, setTyped] = useState("");
  const add = async (event: FormEvent) => {
    event.preventDefault();
    if (typed.trim() && (await save([...pages, typed]))) setTyped("");
  };
  return (
    <form onSubmit={(event) => void add(event)}>
      <label htmlFor="skip">Pages to skip</label>
      <p className="soft">WAPT never opens these, or anything under them, on any site. Findings on them will be missed.</p>
      <div className="field">
        <input id="skip" value={typed} placeholder="/admin" autoComplete="off" spellCheck={false} onChange={(event) => setTyped(event.target.value)} />
        <button className="go">Add</button>
      </div>
      {pages.length > 0 && (
        <ul className="skipped">
          {pages.map((path) => (
            <li key={path}>
              <code>{path}</code>
              <button type="button" className="quiet" aria-label={`Stop skipping ${path}`} onClick={() => void save(pages.filter((other) => other !== path))}>
                Remove
              </button>
            </li>
          ))}
        </ul>
      )}
    </form>
  );
}
