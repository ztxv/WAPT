import { nanoid } from "nanoid";
import { db } from "./db.js";

const COOKIE = "potluck_sid";
const WEEK = 7 * 24 * 60 * 60 * 1000;

const cookieOptions = {
  httpOnly: true,
  sameSite: "lax",
  secure: process.env.NODE_ENV === "production",
  path: "/",
};

export function startSession(res, userId) {
  const id = nanoid(40);
  db.prepare("insert into sessions (id, user_id, expires_at) values (?, ?, ?)").run(id, userId, Date.now() + WEEK);
  res.cookie(COOKIE, id, { ...cookieOptions, maxAge: WEEK });
}

export function endSession(req, res) {
  const id = req.cookies[COOKIE];
  if (id) db.prepare("delete from sessions where id = ?").run(id);
  res.clearCookie(COOKIE, cookieOptions);
}

export function loadUser(req, res, next) {
  const id = req.cookies[COOKIE];
  req.user = id
    ? db
        .prepare(
          `select users.id, users.email from sessions join users on users.id = sessions.user_id
           where sessions.id = ? and sessions.expires_at > ?`,
        )
        .get(id, Date.now())
    : undefined;
  next();
}

export function requireUser(req, res, next) {
  if (!req.user) return res.status(401).json({ error: "Please log in" });
  next();
}
