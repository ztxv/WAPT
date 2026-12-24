import type { NextFunction, Request, Response } from 'express';
import { z } from 'zod';
import { hashToken } from './crypto.js';
import type { Db } from './db.js';

export class HttpError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
  }
}

export function parse<T>(schema: z.ZodType<T>, value: unknown): T {
  const result = schema.safeParse(value);
  if (!result.success) throw new HttpError(400, result.error.issues[0]?.message ?? 'Check what you entered.');
  return result.data;
}

export const COOKIE = 'chore_session';

export interface Person {
  id: number;
  name: string;
  email: string;
  password_hash: string;
}

export function readToken(req: Request): string | null {
  for (const part of (req.headers.cookie ?? '').split(';')) {
    const [name, value] = part.trim().split('=');
    if (name === COOKIE) return value || null;
  }
  return null;
}

function findVisitor(db: Db, req: Request): Person | undefined {
  const token = readToken(req);
  if (!token) return undefined;
  return db
    .prepare('SELECT people.* FROM visits JOIN people ON people.id = visits.person_id WHERE token_hash = ? AND ends_at > ?')
    .get(hashToken(token), Date.now()) as Person | undefined;
}

/** Notes who is asking, if we know. Lets everyone through. */
export function noteUser(db: Db) {
  return (req: Request, res: Response, next: NextFunction) => {
    res.locals.person = findVisitor(db, req);
    next();
  };
}

/** Stops the request unless someone is logged in. */
export function requireUser(db: Db) {
  return (req: Request, res: Response, next: NextFunction) => {
    const person = findVisitor(db, req);
    if (!person) throw new HttpError(401, 'Log in to continue.');
    res.locals.person = person;
    next();
  };
}

export const currentUser = (res: Response): Person => res.locals.person as Person;
