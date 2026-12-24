import { useEffect, useState } from "react";
import { api } from "./api.js";
import EventPage from "./pages/EventPage.jsx";
import Events from "./pages/Events.jsx";
import Login from "./pages/Login.jsx";

export default function App() {
  const [user, setUser] = useState(undefined);
  const [openEvent, setOpenEvent] = useState(null);

  useEffect(() => {
    api("/account/me").then(setUser, () => setUser(null));
  }, []);

  async function logOut() {
    await api("/account/logout", { method: "POST" });
    setUser(null);
    setOpenEvent(null);
  }

  if (user === undefined) return <p>Loading…</p>;
  if (user === null) return <Login onDone={setUser} />;
  return (
    <main>
      <header>
        <h1>Potluck</h1>
        <span>{user.email}</span>
        <button onClick={logOut}>Log out</button>
      </header>
      {openEvent ? <EventPage id={openEvent} onBack={() => setOpenEvent(null)} /> : <Events onOpen={setOpenEvent} />}
    </main>
  );
}
