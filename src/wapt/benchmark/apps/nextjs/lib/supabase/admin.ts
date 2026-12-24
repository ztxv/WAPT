import "server-only";
import { createClient } from "@supabase/supabase-js";

/** Skips row-level security. Only for jobs that have no user, such as the nightly cleanup. */
export function createAdminClient() {
  return createClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, process.env.SUPABASE_SECRET_KEY!, {
    auth: { persistSession: false },
  });
}
