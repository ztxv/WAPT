import { redirect } from "next/navigation";
import { NoteList } from "@/components/note-list";
import { createClient } from "@/lib/supabase/server";

export default async function NotesPage() {
  const supabase = await createClient();
  const { data } = await supabase.auth.getUser();
  if (!data.user) redirect("/login");
  const { data: notes } = await supabase.from("notes").select("id, title, body, pinned").order("created_at", { ascending: false });
  return (
    <main>
      <h1>Your notes</h1>
      <NoteList initial={notes ?? []} />
      <p>
        <a href="/api/export">Download everything</a>
      </p>
    </main>
  );
}
