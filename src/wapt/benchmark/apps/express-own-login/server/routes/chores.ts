import { Router } from 'express';
import { z } from 'zod';
import type { Db } from '../db.js';
import { currentUser, HttpError, parse, requireUser } from '../http.js';

const choreBody = z.object({ title: z.string().trim().min(1).max(100) });
const idParam = z.coerce.number().int().positive();

export function choreRoutes(db: Db): Router {
  const router = Router();
  const guard = requireUser(db);
  router.use('/chores', guard);

  router.get('/chores', (_req, res) => {
    res.json(db.prepare('SELECT id, title, done FROM chores WHERE person_id = ? ORDER BY id').all(currentUser(res).id));
  });

  router.post('/chores', (req, res) => {
    const { title } = parse(choreBody, req.body);
    const { lastInsertRowid } = db.prepare('INSERT INTO chores (person_id, title) VALUES (?, ?)').run(currentUser(res).id, title);
    res.status(201).json({ id: Number(lastInsertRowid) });
  });

  router.delete('/chores/:id', (req, res) => {
    const id = parse(idParam, req.params.id);
    const { changes } = db.prepare('DELETE FROM chores WHERE id = ? AND person_id = ?').run(id, currentUser(res).id);
    if (!changes) throw new HttpError(404, 'That chore no longer exists.');
    res.json({ ok: true });
  });

  return router;
}
