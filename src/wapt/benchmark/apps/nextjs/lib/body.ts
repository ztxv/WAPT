import { NextResponse } from "next/server";
import { z } from "zod";

export const noteShape = z.object({
  title: z.string().trim().min(1).max(200),
  body: z.string().max(20_000).default(""),
  pinned: z.boolean().default(false),
});

export async function readBody<T extends z.ZodType>(request: Request, shape: T) {
  const raw = await request.json().catch(() => null);
  const result = shape.safeParse(raw);
  if (!result.success) {
    return { rejected: NextResponse.json({ error: z.flattenError(result.error) }, { status: 422 }) } as const;
  }
  return { value: result.data as z.infer<T> } as const;
}
