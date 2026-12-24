"use client";

import { useState } from "react";

type Note = { id: string; title: string; body: string; pinned: boolean };

export function NoteList({ initial }: { initial: Note[] }) {
  const [notes, setNotes] = useState(initial);

  async function refresh() {
    const response = await fetch("/api/notes");
    setNotes(await response.json());
  }

  async function add(formData: FormData) {
    await fetch("/api/notes", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ title: formData.get("title"), body: formData.get("body") }),
    });
    await refresh();
  }

  async function togglePin(note: Note) {
    await fetch(`/api/notes/${note.id}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ pinned: !note.pinned }),
    });
    await refresh();
  }

  async function remove(id: string) {
    await fetch(`/api/notes/${id}`, { method: "DELETE" });
    await refresh();
  }

  return (
    <>
      <form action={add}>
        <input name="title" placeholder="Where did you go?" required />
        <textarea name="body" placeholder="What did you see?" />
        <button>Save note</button>
      </form>
      <ul>
        {notes.map((note) => (
          <li key={note.id}>
            <strong>{note.title}</strong> <button onClick={() => togglePin(note)}>{note.pinned ? "Unpin" : "Pin"}</button>{" "}
            <button onClick={() => remove(note.id)}>Delete</button>
            <p>{note.body}</p>
          </li>
        ))}
      </ul>
    </>
  );
}
