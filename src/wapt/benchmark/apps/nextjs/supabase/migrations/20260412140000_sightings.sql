-- Birds and other animals mentioned in a note
create table public.sightings (
  id bigint generated always as identity primary key,
  note_id uuid not null references public.notes (id) on delete cascade,
  species text not null,
  seen integer not null default 1
);

alter table public.sightings enable row level security;

create policy "People manage sightings on their own notes" on public.sightings for all using (
  exists (select 1 from public.notes where notes.id = sightings.note_id and notes.user_id = (select auth.uid()))
);
