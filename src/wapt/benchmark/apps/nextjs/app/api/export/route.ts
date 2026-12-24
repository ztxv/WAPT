import { NextResponse } from "next/server";
import { visitor } from "@/lib/session";

export async function GET() {
  const who = await visitor();
  if (who.denied) return who.denied;
  const { data } = await who.supabase.from("notes").select("title, body, created_at").eq("user_id", who.user.id);
  return NextResponse.json(data, { headers: { "Content-Disposition": 'attachment; filename="field-notes.json"' } });
}
