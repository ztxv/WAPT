import { Router } from "express";
import { db } from "../db.js";
import { HttpError } from "../http.js";
import { accept, NewDish, NewEvent, toId } from "../input.js";

const router = Router();

function ownEvent(id, user) {
  const event = db.prepare("select * from events where id = ? and owner_id = ?").get(id, user.id);
  if (!event) throw new HttpError(404, "Event not found");
  return event;
}

router.get("/", (req, res) => {
  const rows = db.prepare("select id, title, starts_at from events where owner_id = ? order by starts_at").all(req.user.id);
  res.json(rows);
});

router.post("/", (req, res) => {
  const event = accept(NewEvent, req.body);
  const { lastInsertRowid } = db
    .prepare("insert into events (owner_id, title, starts_at, notes) values (?, ?, ?, ?)")
    .run(req.user.id, event.title, event.when, event.notes);
  res.status(201).json({ id: lastInsertRowid });
});

router.get("/:id", (req, res) => {
  const event = ownEvent(toId(req.params.id), req.user);
  const dishes = db.prepare("select id, name, serves from dishes where event_id = ?").all(event.id);
  res.json({ ...event, dishes });
});

router.patch("/:id", (req, res) => {
  const event = ownEvent(toId(req.params.id), req.user);
  const changes = accept(NewEvent.partial(), req.body);
  const next = { title: event.title, when: event.starts_at, notes: event.notes, ...changes };
  db.prepare("update events set title = ?, starts_at = ?, notes = ? where id = ?").run(next.title, next.when, next.notes, event.id);
  res.json({ ok: true });
});

router.delete("/:id", (req, res) => {
  const event = ownEvent(toId(req.params.id), req.user);
  db.prepare("delete from events where id = ?").run(event.id);
  res.status(204).end();
});

router.post("/:id/dishes", (req, res) => {
  const event = ownEvent(toId(req.params.id), req.user);
  const dish = accept(NewDish, req.body);
  db.prepare("insert into dishes (event_id, user_id, name, serves) values (?, ?, ?, ?)").run(event.id, req.user.id, dish.name, dish.serves);
  res.status(201).json({ ok: true });
});

export default router;
