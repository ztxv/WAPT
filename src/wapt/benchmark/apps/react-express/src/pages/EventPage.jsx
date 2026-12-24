import DOMPurify from "dompurify";
import { marked } from "marked";
import { useEffect, useState } from "react";
import { api } from "../api.js";

export default function EventPage({ id, onBack }) {
  const [event, setEvent] = useState(null);
  const load = () => api(`/events/${id}`).then(setEvent);
  useEffect(() => {
    load();
  }, [id]);

  async function addDish(submitted) {
    submitted.preventDefault();
    const form = new FormData(submitted.target);
    await api(`/events/${id}/dishes`, { method: "POST", body: { name: form.get("name"), serves: Number(form.get("serves")) } });
    submitted.target.reset();
    load();
  }

  async function remove() {
    await api(`/events/${id}`, { method: "DELETE" });
    onBack();
  }

  if (!event) return <p>Loading…</p>;
  const notes = DOMPurify.sanitize(marked.parse(event.notes));
  return (
    <article>
      <button className="link" onClick={onBack}>
        All events
      </button>
      <h2>{event.title}</h2>
      <div dangerouslySetInnerHTML={{ __html: notes }} />
      <ul>
        {event.dishes.map((dish) => (
          <li key={dish.id}>
            {dish.name}, serves {dish.serves}
          </li>
        ))}
      </ul>
      <form onSubmit={addDish}>
        <input name="name" placeholder="I'm bringing…" required />
        <input name="serves" type="number" min="1" max="100" defaultValue="6" required />
        <button>Add dish</button>
      </form>
      <button onClick={remove}>Delete event</button>
    </article>
  );
}
