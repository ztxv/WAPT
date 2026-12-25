import { Router, type Response } from 'express';
import { rateLimit } from 'express-rate-limit';
import { z } from 'zod';
import { hashPassword, hashToken, newToken, verifyPassword } from '../crypto.js';
import type { Db } from '../db.js';
import { COOKIE, currentUser, HttpError, noteUser, parse, readToken, requireUser, type Person } from '../http.js';

const WEEK = 7 * 24 * 60 * 60 * 1000;

const email = z.string().trim().toLowerCase().pipe(z.email().max(200));
const newPassword = z.string().min(10, 'Use at least 10 characters.').max(200);
const signupBody = z.object({ name: z.string().trim().min(1).max(60), email, password: newPassword });
const loginBody = z.object({ email, password: z.string().max(200) });
const passwordBody = z.object({ current: z.string().max(200), next: newPassword });

// Checked when nobody has the email, so the answer takes just as long.
const NOBODY = hashPassword(newToken());

function findByEmail(db: Db, address: string): Person | undefined {
  return db.prepare('SELECT * FROM people WHERE email = ?').get(address) as Person | undefined;
}

function startVisit(db: Db, res: Response, personId: number): void {
  const token = newToken();
  db.prepare('INSERT INTO visits (token_hash, person_id, ends_at) VALUES (?, ?, ?)').run(hashToken(token), personId, Date.now() + WEEK);
  res.cookie(COOKIE, token, { httpOnly: true, sameSite: 'lax', secure: process.env.NODE_ENV === 'production', maxAge: WEEK });
}

export function accountRoutes(db: Db): Router {
  const router = Router();
  const signedIn = requireUser(db);
  const fewTries = rateLimit({ windowMs: 15 * 60 * 1000, limit: 10 });

  router.post('/auth/signup', fewTries, (req, res) => {
    const body = parse(signupBody, req.body);
    if (findByEmail(db, body.email)) throw new HttpError(409, 'That email already has an account.');
    const { lastInsertRowid } = db
      .prepare('INSERT INTO people (name, email, password_hash) VALUES (?, ?, ?)')
      .run(body.name, body.email, hashPassword(body.password));
    startVisit(db, res, Number(lastInsertRowid));
    res.status(201).json({ name: body.name });
  });

  router.post('/auth/login', fewTries, (req, res) => {
    const body = parse(loginBody, req.body);
    const row = findByEmail(db, body.email);
    const matches = verifyPassword(body.password, row?.password_hash ?? NOBODY);
    if (!row || !matches) throw new HttpError(401, 'That email and password do not match.');
    startVisit(db, res, row.id);
    res.json({ name: row.name });
  });

  router.post('/auth/logout', (req, res) => {
    const token = readToken(req);
    if (token) db.prepare('DELETE FROM visits WHERE token_hash = ?').run(hashToken(token));
    res.clearCookie(COOKIE);
    res.json({ ok: true });
  });

  router.get('/status', noteUser(db), (_req, res) => {
    res.json({ name: (res.locals.person as Person | undefined)?.name ?? null });
  });

  router.get('/me', signedIn, (_req, res) => {
    const { name, email } = currentUser(res);
    res.json({ name, email });
  });

  router.get('/people', signedIn, (_req, res) => {
    res.json(db.prepare('SELECT id, name, email FROM people ORDER BY name').all());
  });

  router.put('/me/password', signedIn, (req, res) => {
    const body = parse(passwordBody, req.body);
    const me = currentUser(res);
    if (!verifyPassword(body.current, me.password_hash)) throw new HttpError(400, 'That is not your current password.');
    db.prepare('UPDATE people SET password_hash = ? WHERE id = ?').run(hashPassword(body.next), me.id);
    res.json({ ok: true });
  });

  return router;
}
