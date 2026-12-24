import { useEffect, useState } from "react";
import { api } from "../api.js";

export default function Events({ onOpen }) {
  const [events, setEvents] = useState([]);
  const load = () => api("/events").then(setEvents);
  useEffect(() => {
    load();
  }, []);

  async function add(event) {
    event.preventDefault();
    const form = new FormData(event.target);
    await api("/events", {
      method: "POST",
      body: { title: form.get("title"), when: new Date(form.get("when")).toISOString(), notes: form.get("notes") },
    });
    event.target.reset();
    load();
  }

  return (
    <>
      <ul>
        {events.map((item) => (
          <li key={item.id}>
            <button className="link" onClick={() => onOpen(item.id)}>
              {item.title}
            </button>{" "}
            {new Date(item.starts_at).toLocaleDateString()}
          </li>
        ))}
      </ul>
      <form onSubmit={add}>
        <input name="title" placeholder="What are we celebrating?" required />
        <input name="when" type="datetime-local" required />
        <textarea name="notes" placeholder="Notes, in Markdown" />
        <button>Add event</button>
      </form>
    </>
  );
}
