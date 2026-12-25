import express, { Router } from 'express';
import { z } from 'zod';
import { signatureMatches } from '../crypto.js';
import type { Db } from '../db.js';
import { HttpError, parse } from '../http.js';

const delivery = z.object({ order: z.string().max(60), arrives: z.string().max(40) });

export function deliveryRoutes(db: Db): Router {
  const router = Router();
  const secret = process.env.SHOP_SECRET ?? '';

  // Called by the shop's server. It has no login, but it signs what it sends.
  router.post('/webhook/deliveries', express.raw({ type: 'application/json', limit: '20kb' }), (req, res) => {
    if (!secret || !signatureMatches(req.body, req.get('x-shop-signature') ?? '', secret)) throw new HttpError(403, 'Bad signature.');
    const body = parse(delivery, JSON.parse(req.body.toString('utf8')));
    db.prepare('INSERT INTO deliveries (body) VALUES (?)').run(JSON.stringify(body));
    res.json({ ok: true });
  });

  return router;
}
