import { NextResponse } from "next/server";
import { z } from "zod";
import { noteShape, readBody } from "@/lib/body";
import { visitor } from "@/lib/session";

type Context = { params: Promise<{ id: string }> };
const isId = (value: string) => z.uuid().safeParse(value).success;

export async function PATCH(request: Request, { params }: Context) {
  const who = await visitor();
  if (who.denied) return who.denied;
  const { id } = await params;
  if (!isId(id)) return NextResponse.json({ error: "Not found" }, { status: 404 });
  const input = await readBody(request, noteShape.partial());
  if (input.rejected) return input.rejected;
  await who.supabase.from("notes").update(input.value).eq("id", id);
  return NextResponse.json({ ok: true });
}

export async function DELETE(_request: Request, { params }: Context) {
  const who = await visitor();
  if (who.denied) return who.denied;
  const { id } = await params;
  if (!isId(id)) return NextResponse.json({ error: "Not found" }, { status: 404 });
  await who.supabase.from("notes").delete().eq("id", id);
  return new Response(null, { status: 204 });
}
