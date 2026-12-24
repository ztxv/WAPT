import { z } from "zod";
import { HttpError } from "./http.js";

/** Check a value against a schema, or answer 400 with the first thing that's wrong. */
export function accept(shape, value) {
  const result = shape.safeParse(value);
  if (!result.success) {
    const issue = result.error.issues[0];
    throw new HttpError(400, `${issue.path.join(".") || "input"}: ${issue.message}`);
  }
  return result.data;
}

const Id = z.coerce.number().int().positive();
export const toId = (value) => accept(Id, value);

export const Credentials = z.object({
  email: z.email().max(200).toLowerCase(),
  password: z.string().min(10).max(200),
});

export const NewEvent = z.object({
  title: z.string().trim().min(1).max(120),
  when: z.iso.datetime(),
  notes: z.string().max(4000).default(""),
});

export const NewDish = z.object({
  name: z.string().trim().min(1).max(80),
  serves: z.number().int().min(1).max(100),
});
