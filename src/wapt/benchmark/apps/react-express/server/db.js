import path from "node:path";
import { fileURLToPath } from "node:url";
import Database from "better-sqlite3";

const file = process.env.DATABASE_FILE || path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "potluck.db");
export const db = new Database(file);
db.pragma("journal_mode = WAL");
db.pragma("foreign_keys = ON");

db.exec(`
  create table if not exists users (
    id integer primary key,
    email text not null unique,
    password_hash text not null
  );
  create table if not exists sessions (
    id text primary key,
    user_id integer not null references users(id) on delete cascade,
    expires_at integer not null
  );
  create table if not exists events (
    id integer primary key,
    owner_id integer not null references users(id) on delete cascade,
    title text not null,
    starts_at text not null,
    notes text not null default ''
  );
  create table if not exists dishes (
    id integer primary key,
    event_id integer not null references events(id) on delete cascade,
    user_id integer not null references users(id) on delete cascade,
    name text not null,
    serves integer not null
  );
`);
