import { useEffect, useRef, useSyncExternalStore } from "react";
import { connection, getSession } from "./api";
import { Copy, Failed, GitHubMark, Notice } from "./parts/basics";
import { ThemeButton } from "./parts/ThemeButton";
import { router, useShown } from "./router";
import { NewScan } from "./screens/NewScan";
import { Past } from "./screens/Past";
import { Scan } from "./screens/Scan";
import { SettingsScreen } from "./screens/Settings";
import { useToast } from "./toast";

const LINKS = [
  { screen: "new", href: "#/", title: "New scan" },
  { screen: "past", href: "#/past", title: "Past scans" },
  { screen: "settings", href: "#/settings", title: "Settings" },
] as const;

const useOnline = () => useSyncExternalStore(connection.subscribe, connection.getOnline);

/** Check that WAPT is still running, so the page can say so before someone clicks something. */
function useHeartbeat(online: boolean) {
  useEffect(() => {
    const check = () => void getSession().catch(() => undefined);
    check();
    const timer = setInterval(check, online ? 8_000 : 3_000);
    return () => clearInterval(timer);
  }, [online]);
}

export function App() {
  const online = useOnline();
  const { route, page, gliding } = useShown();
  useHeartbeat(online);
  const wasOffline = useRef(false);
  useEffect(() => {
    // Fill the page in when WAPT comes back. What was already on screen stays readable until then.
    if (online && wasOffline.current) void router.refresh();
    wasOffline.current = !online;
  }, [online]);

  const title = LINKS.find(({ screen }) => screen === route.screen)?.title ?? (page?.screen === "scan" ? page.site : "Scan");
  useEffect(() => {
    document.title = `${title} | WAPT`;
  }, [title]);

  return (
    <>
      <header className="top">
        <div className="wrap">
          <a className="logo" href="#/" aria-label="WAPT, new scan">
            W.A.P.T
          </a>
          <nav aria-label="Main">
            {LINKS.map(({ screen, href, title }) => (
              <a
                key={screen}
                href={href}
                // A results page belongs to the past scans, so that one stays marked.
                aria-current={screen === route.screen ? "page" : route.screen === "scan" && screen === "past" ? "true" : undefined}
              >
                {title}
              </a>
            ))}
          </nav>
          <ThemeButton />
        </div>
      </header>
      <main className="wrap">
        {!online && <Stopped />}
        {page?.screen === "new" && <NewScan page={page} />}
        {page?.screen === "past" && <Past page={page} gliding={gliding} />}
        {page?.screen === "settings" && <SettingsScreen page={page} />}
        {page?.screen === "scan" && route.screen === "scan" && <Scan key={route.id} page={page} route={route} />}
        {page?.screen === "failed" && online && <Failed message={page.message} again={() => void router.refresh()} />}
      </main>
      <ToastBox />
      <footer className="foot">
        <div className="wrap">
          <span>A clean scan doesn't prove an app is secure.</span>
          <span>
            <a href="/plain">Plain view</a>
            <a href="https://github.com/ztxv/WAPT" target="_blank" rel="noreferrer">
              <GitHubMark />
              View on GitHub
            </a>
          </span>
        </div>
      </footer>
    </>
  );
}

function ToastBox() {
  const toast = useToast();
  return (
    <div className="toasts" role="status">
      {toast && (
        <p className="toast">
          {toast.text}
          {toast.action && (
            <button className="go" onClick={toast.action.run}>
              {toast.action.label}
            </button>
          )}
        </p>
      )}
    </div>
  );
}

function Stopped() {
  const session = connection.session;
  return (
    <Notice title="WAPT has stopped answering" urgent>
      <p>The window it was running in may have been closed. Start it again with this command, and this page will carry on by itself:</p>
      <Copy text={session?.commands.serve ?? "wapt serve"} />
      {session && (
        <>
          <p>Your saved reports still work without it. Open this folder and double-click index.html:</p>
          <Copy text={session.reports_folder} />
        </>
      )}
    </Notice>
  );
}
