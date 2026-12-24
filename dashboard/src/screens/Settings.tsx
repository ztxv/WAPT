import { useRef, useState } from "react";
import { connection, saveSettings } from "../api";
import { Choice } from "../parts/Choice";
import { Copy } from "../parts/basics";
import { KindChoice } from "../parts/KindChoice";
import { router, type Page } from "../router";
import { count } from "../text";
import { setLook, useLook, type Look } from "../theme";
import type { KindId } from "../types";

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
  const [problem, setProblem] = useState<string | null>(null);
  const timer = useRef<number | undefined>(undefined);

  const save = (changes: Parameters<typeof saveSettings>[0]) =>
    saveSettings(changes).then(
      (settings) => {
        setProblem(null);
        router.replace(page, { screen: "settings", settings });
      },
      (error: Error) => setProblem(`That wasn't saved. ${error.message}`),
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
        <p className="soft">Everything stays on this computer. Double-click index.html in this folder to see every report:</p>
        <Copy text={connection.session?.reports_folder ?? "scans"} label="the folder" />
      </section>
    </div>
  );
}
