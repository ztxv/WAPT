import bcrypt from "bcryptjs";
import { Router } from "express";
import { rateLimit } from "express-rate-limit";
import { endSession, requireUser, startSession } from "../auth.js";
import { db } from "../db.js";
import { HttpError } from "../http.js";
import { accept, Credentials } from "../input.js";

const router = Router();
const guard = rateLimit({ windowMs: 15 * 60 * 1000, limit: 20, standardHeaders: true, legacyHeaders: false });

// Compared against when the email is unknown, so both cases take as long.
const NOBODY = bcrypt.hashSync("nobody has this password", 12);

router.post("/register", guard, async (req, res) => {
  const { email, password } = accept(Credentials, req.body);
  const hash = await bcrypt.hash(password, 12);
  const added = db.prepare("insert or ignore into users (email, password_hash) values (?, ?)").run(email, hash);
  if (!added.changes) throw new HttpError(409, "That email can't be used");
  startSession(res, added.lastInsertRowid);
  res.status(201).json({ email });
});

router.post("/login", guard, async (req, res) => {
  const { email, password } = accept(Credentials, req.body);
  const user = db.prepare("select * from users where email = ?").get(email);
  const matches = await bcrypt.compare(password, user?.password_hash ?? NOBODY);
  if (!user || !matches) throw new HttpError(401, "Wrong email or password");
  startSession(res, user.id);
  res.json({ email: user.email });
});

router.post("/logout", (req, res) => {
  endSession(req, res);
  res.status(204).end();
});

router.get("/me", requireUser, (req, res) => {
  res.json({ email: req.user.email });
});

export default router;
