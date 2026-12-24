import { NextResponse } from "next/server";
import { createClient } from "@/lib/supabase/server";

/** The signed-in visitor and a database client that acts as them, or a 401 to send back. */
export async function visitor() {
  const supabase = await createClient();
  const { data } = await supabase.auth.getUser();
  if (!data.user) return { denied: NextResponse.json({ error: "Not signed in" }, { status: 401 }) } as const;
  return { user: data.user, supabase } as const;
}
