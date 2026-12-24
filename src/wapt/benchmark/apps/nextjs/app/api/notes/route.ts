import { NextResponse } from "next/server";
import { noteShape, readBody } from "@/lib/body";
import { visitor } from "@/lib/session";

export async function GET() {
  const who = await visitor();
  if (who.denied) return who.denied;
  const { data, error } = await who.supabase.from("notes").select("id, title, body, pinned").order("created_at", { ascending: false });
  if (error) return NextResponse.json({ error: "Couldn't load your notes" }, { status: 500 });
  return NextResponse.json(data);
}

export async function POST(request: Request) {
  const who = await visitor();
  if (who.denied) return who.denied;
  const input = await readBody(request, noteShape);
  if (input.rejected) return input.rejected;
  const { error } = await who.supabase.from("notes").insert({ ...input.value, user_id: who.user.id });
  if (error) return NextResponse.json({ error: "Couldn't save that note" }, { status: 500 });
  return NextResponse.json({ ok: true }, { status: 201 });
}
