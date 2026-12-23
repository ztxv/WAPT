import { useEffect } from "react";
import { connection, getSession } from "./api";
import { useOnline, useRoute } from "./hooks";
import { Notice } from "./parts/basics";
import { Home } from "./screens/Home";
import { Scan } from "./screens/Scan";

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
  const route = useRoute();
  useHeartbeat(online);
  const [screen, id, findingId] = route;
  return (
    <>
      <header className="bar">
        <a className="mark" href="#/">
          WAPT
        </a>
        <nav>
          <a href="#/">Scans</a>
          <a href="/plain">Plain view</a>
        </nav>
      </header>
      <main>
        {!online && <Stopped />}
        {screen === "scan" && id ? <Scan key={id} id={id} findingId={findingId} /> : <Home />}
      </main>
      {!online && (
        <div className="strip">
          WAPT has stopped answering.{" "}
          <button className="link" onClick={() => scrollTo(0, 0)}>
            See what to do
          </button>
        </div>
      )}
      <footer>WAPT looks for common mistakes from the outside. A clean result doesn't prove that an app is secure.</footer>
    </>
  );
}

function Stopped() {
  const folder = connection.session?.reports_folder;
  return (
    <Notice title="WAPT has stopped answering" urgent>
      <p>
        The window it was running in may have been closed. Start it again with the command below, and this page will
        carry on by itself.
      </p>
      <pre>python -m wapt serve</pre>
      {folder && (
        <>
          <p>Your saved reports still work without it. Open this folder, pick a scan, and double-click report.html:</p>
          <pre>{folder}</pre>
        </>
      )}
    </Notice>
  );
}
