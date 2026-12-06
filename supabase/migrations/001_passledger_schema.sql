-- PassLedger PostgreSQL Schema & Strict Row-Level Security (RLS)
-- Designed for Supabase / PostgreSQL with Realtime enabled

create extension if not exists pgcrypto;

-- 1. Events table (white-label event configuration)
create table if not exists public.events (
  id uuid primary key default gen_random_uuid(),
  title text not null,
  subtitle text not null default '',
  event_date date not null,
  start_time text not null,
  venue_name text not null,
  venue_address text not null default '',
  entry_rules text not null default 'Valid ID required · Non-transferable pass',
  allow_reentry boolean not null default false,
  admin_pin_hash text not null,
  created_at timestamptz not null default now()
);

-- 2. Passes table (private organizer ledger + gate state)
create table if not exists public.passes (
  id uuid primary key default gen_random_uuid(),
  event_id uuid not null references public.events(id) on delete cascade,
  pass_code text not null unique,
  full_name text not null,
  pass_tier text not null default 'Standard' check (pass_tier in ('Standard', 'General', 'VIP', 'Crew')),
  age_group_or_tag text,
  phone text,
  internal_notes text,
  entry_done boolean not null default false,
  entry_at timestamptz,
  exit_done boolean not null default false,
  exit_at timestamptz,
  is_revoked boolean not null default false,
  created_at timestamptz not null default now()
);

create index if not exists idx_passes_event_id on public.passes(event_id);
create index if not exists idx_passes_pass_code on public.passes(pass_code);

-- 3. Gate scan activity log (private to organizer & gate consoles)
create table if not exists public.gate_logs (
  id uuid primary key default gen_random_uuid(),
  event_id uuid not null references public.events(id) on delete cascade,
  pass_code text not null,
  guest_name text not null,
  pass_tier text,
  outcome text not null,
  scanned_at timestamptz not null default now(),
  detail text not null default ''
);

create index if not exists idx_gate_logs_event_scanned on public.gate_logs(event_id, scanned_at desc);

-- 4. Enable Row-Level Security (RLS)
alter table public.events enable row level security;
alter table public.passes enable row level security;
alter table public.gate_logs enable row level security;

-- Revoke direct anonymous access on raw tables so private fields
-- (phone, internal_notes, admin_pin_hash, gate_logs, full guest lists) are NEVER exposed publicly.
revoke all on public.events from anon;
revoke all on public.passes from anon;
revoke all on public.gate_logs from anon;

-- Authenticated organizers (Supabase Auth) get full ledger access
create policy "Authenticated organizers can manage events"
  on public.events
  for all
  to authenticated
  using (true)
  with check (true);

create policy "Authenticated organizers can manage passes"
  on public.passes
  for all
  to authenticated
  using (true)
  with check (true);

create policy "Authenticated organizers can manage gate logs"
  on public.gate_logs
  for all
  to authenticated
  using (true)
  with check (true);

-- 5. Public-safe single-pass lookup RPC (accessible to anonymous QR scanners)
-- Returns ONLY public-safe fields for a single pass_code; never exposes phone,
-- internal_notes, admin_pin_hash, or other guests.
create or replace function public.get_public_pass(p_pass_code text)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_result jsonb;
begin
  select jsonb_build_object(
    'pass_code', p.pass_code,
    'full_name', p.full_name,
    'pass_tier', p.pass_tier,
    'age_group_or_tag', p.age_group_or_tag,
    'entry_done', p.entry_done,
    'entry_at', p.entry_at,
    'exit_done', p.exit_done,
    'exit_at', p.exit_at,
    'is_revoked', p.is_revoked,
    'status', case
      when p.is_revoked then 'REVOKED'
      when p.exit_done then 'EXITED'
      when p.entry_done then 'INSIDE VENUE'
      else 'VALID'
    end,
    'event', jsonb_build_object(
      'id', e.id,
      'title', e.title,
      'subtitle', e.subtitle,
      'event_date', e.event_date,
      'start_time', e.start_time,
      'venue_name', e.venue_name,
      'venue_address', e.venue_address,
      'entry_rules', e.entry_rules,
      'allow_reentry', e.allow_reentry
    )
  )
  into v_result
  from public.passes p
  join public.events e on e.id = p.event_id
  where upper(p.pass_code) = upper(trim(p_pass_code))
  limit 1;

  return v_result;
end;
$$;

grant execute on function public.get_public_pass(text) to anon, authenticated;

-- Public-safe event metadata (excludes admin_pin_hash)
create or replace function public.get_public_event()
returns jsonb
language sql
security definer
set search_path = public
as $$
  select jsonb_build_object(
    'id', e.id,
    'title', e.title,
    'subtitle', e.subtitle,
    'event_date', e.event_date,
    'start_time', e.start_time,
    'venue_name', e.venue_name,
    'venue_address', e.venue_address,
    'entry_rules', e.entry_rules,
    'allow_reentry', e.allow_reentry,
    'created_at', e.created_at
  )
  from public.events e
  order by e.created_at asc
  limit 1;
$$;

grant execute on function public.get_public_event() to anon, authenticated;

-- 6. PIN-verified organizer RPCs (enforces admin_pin_hash inside Postgres)
create or replace function public.verify_organizer_pin(p_event_id uuid, p_pin_hash text)
returns boolean
language sql
security definer
set search_path = public
as $$
  select exists (
    select 1 from public.events
    where id = p_event_id and admin_pin_hash = p_pin_hash
  );
$$;

create or replace function public.admin_list_passes(p_event_id uuid, p_pin_hash text)
returns setof public.passes
language plpgsql
security definer
set search_path = public
as $$
begin
  if not public.verify_organizer_pin(p_event_id, p_pin_hash) then
    raise exception 'Unauthorized organizer passcode';
  end if;

  return query
  select * from public.passes
  where event_id = p_event_id
  order by created_at desc;
end;
$$;

create or replace function public.admin_create_passes(p_event_id uuid, p_pin_hash text, p_rows jsonb)
returns setof public.passes
language plpgsql
security definer
set search_path = public
as $$
begin
  if not public.verify_organizer_pin(p_event_id, p_pin_hash) then
    raise exception 'Unauthorized organizer passcode';
  end if;

  return query
  insert into public.passes (
    event_id,
    pass_code,
    full_name,
    pass_tier,
    age_group_or_tag,
    phone,
    internal_notes
  )
  select
    p_event_id,
    upper(trim(r->>'pass_code')),
    trim(r->>'full_name'),
    coalesce(nullif(trim(r->>'pass_tier'), ''), 'Standard'),
    nullif(trim(r->>'age_group_or_tag'), ''),
    nullif(trim(r->>'phone'), ''),
    nullif(trim(r->>'internal_notes'), '')
  from jsonb_array_elements(p_rows) as r
  returning *;
end;
$$;

create or replace function public.admin_update_pass_entry_exit(
  p_pass_id uuid,
  p_pin_hash text,
  p_entry_done boolean default null,
  p_exit_done boolean default null
)
returns public.passes
language plpgsql
security definer
set search_path = public
as $$
declare
  v_pass public.passes;
  v_next_entry boolean;
  v_next_exit boolean;
begin
  select * into v_pass from public.passes where id = p_pass_id;
  if not found then
    raise exception 'Pass not found';
  end if;

  if not public.verify_organizer_pin(v_pass.event_id, p_pin_hash) then
    raise exception 'Unauthorized organizer passcode';
  end if;

  v_next_exit := coalesce(p_exit_done, v_pass.exit_done);
  v_next_entry := case when v_next_exit then true else coalesce(p_entry_done, v_pass.entry_done) end;

  update public.passes
  set
    entry_done = v_next_entry,
    entry_at = case when v_next_entry then coalesce(v_pass.entry_at, now()) else null end,
    exit_done = v_next_exit,
    exit_at = case when v_next_exit then coalesce(v_pass.exit_at, now()) else null end
  where id = p_pass_id
  returning * into v_pass;

  return v_pass;
end;
$$;

create or replace function public.admin_toggle_pass_revoked(
  p_pass_id uuid,
  p_pin_hash text,
  p_is_revoked boolean
)
returns public.passes
language plpgsql
security definer
set search_path = public
as $$
declare
  v_pass public.passes;
begin
  select * into v_pass from public.passes where id = p_pass_id;
  if not found then
    raise exception 'Pass not found';
  end if;

  if not public.verify_organizer_pin(v_pass.event_id, p_pin_hash) then
    raise exception 'Unauthorized organizer passcode';
  end if;

  update public.passes
  set is_revoked = p_is_revoked
  where id = p_pass_id
  returning * into v_pass;

  return v_pass;
end;
$$;

create or replace function public.admin_reentry_override(
  p_pass_id uuid,
  p_pin_hash text
)
returns public.passes
language plpgsql
security definer
set search_path = public
as $$
declare
  v_pass public.passes;
  v_allow boolean;
begin
  select * into v_pass from public.passes where id = p_pass_id;
  if not found then
    raise exception 'Pass not found';
  end if;

  if not public.verify_organizer_pin(v_pass.event_id, p_pin_hash) then
    raise exception 'Unauthorized organizer passcode';
  end if;

  select allow_reentry into v_allow from public.events where id = v_pass.event_id;
  if not coalesce(v_allow, false) then
    raise exception 'Re-entry is disabled in Event Settings';
  end if;

  update public.passes
  set
    entry_done = true,
    entry_at = now(),
    exit_done = false,
    exit_at = null
  where id = p_pass_id
  returning * into v_pass;

  return v_pass;
end;
$$;

create or replace function public.admin_update_event(
  p_event_id uuid,
  p_pin_hash text,
  p_payload jsonb
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_event public.events;
begin
  if not public.verify_organizer_pin(p_event_id, p_pin_hash) then
    raise exception 'Unauthorized organizer passcode';
  end if;

  update public.events
  set
    title = coalesce(nullif(trim(p_payload->>'title'), ''), title),
    subtitle = coalesce(p_payload->>'subtitle', subtitle),
    event_date = coalesce((p_payload->>'event_date')::date, event_date),
    start_time = coalesce(nullif(trim(p_payload->>'start_time'), ''), start_time),
    venue_name = coalesce(nullif(trim(p_payload->>'venue_name'), ''), venue_name),
    venue_address = coalesce(p_payload->>'venue_address', venue_address),
    entry_rules = coalesce(nullif(trim(p_payload->>'entry_rules'), ''), entry_rules),
    allow_reentry = coalesce((p_payload->>'allow_reentry')::boolean, allow_reentry),
    admin_pin_hash = coalesce(nullif(trim(p_payload->>'new_pin_hash'), ''), admin_pin_hash)
  where id = p_event_id
  returning * into v_event;

  return jsonb_build_object(
    'id', v_event.id,
    'title', v_event.title,
    'subtitle', v_event.subtitle,
    'event_date', v_event.event_date,
    'start_time', v_event.start_time,
    'venue_name', v_event.venue_name,
    'venue_address', v_event.venue_address,
    'entry_rules', v_event.entry_rules,
    'allow_reentry', v_event.allow_reentry,
    'created_at', v_event.created_at
  );
end;
$$;

create or replace function public.admin_list_gate_logs(p_event_id uuid, p_pin_hash text)
returns setof public.gate_logs
language plpgsql
security definer
set search_path = public
as $$
begin
  if not public.verify_organizer_pin(p_event_id, p_pin_hash) then
    raise exception 'Unauthorized organizer passcode';
  end if;

  return query
  select * from public.gate_logs
  where event_id = p_event_id
  order by scanned_at desc
  limit 60;
end;
$$;

create or replace function public.admin_append_gate_log(
  p_event_id uuid,
  p_pin_hash text,
  p_pass_code text,
  p_guest_name text,
  p_pass_tier text,
  p_outcome text,
  p_detail text
)
returns public.gate_logs
language plpgsql
security definer
set search_path = public
as $$
declare
  v_log public.gate_logs;
begin
  if not public.verify_organizer_pin(p_event_id, p_pin_hash) then
    raise exception 'Unauthorized organizer passcode';
  end if;

  insert into public.gate_logs (
    event_id, pass_code, guest_name, pass_tier, outcome, detail
  )
  values (
    p_event_id, p_pass_code, p_guest_name, p_pass_tier, p_outcome, p_detail
  )
  returning * into v_log;

  return v_log;
end;
$$;

grant execute on function public.verify_organizer_pin(uuid, text) to anon, authenticated;
grant execute on function public.admin_list_passes(uuid, text) to anon, authenticated;
grant execute on function public.admin_create_passes(uuid, text, jsonb) to anon, authenticated;
grant execute on function public.admin_update_pass_entry_exit(uuid, text, boolean, boolean) to anon, authenticated;
grant execute on function public.admin_toggle_pass_revoked(uuid, text, boolean) to anon, authenticated;
grant execute on function public.admin_reentry_override(uuid, text) to anon, authenticated;
grant execute on function public.admin_update_event(uuid, text, jsonb) to anon, authenticated;
grant execute on function public.admin_list_gate_logs(uuid, text) to anon, authenticated;
grant execute on function public.admin_append_gate_log(uuid, text, text, text, text, text, text) to anon, authenticated;

-- 7. Enable Realtime on passes, events, and gate_logs
alter publication supabase_realtime add table public.passes;
alter publication supabase_realtime add table public.events;
alter publication supabase_realtime add table public.gate_logs;

-- 8. Pre-seeded Sample Event & 8 Sample Passes (Default Passcode: PASS-2026)
insert into public.events (
  id,
  title,
  subtitle,
  event_date,
  start_time,
  venue_name,
  venue_address,
  entry_rules,
  allow_reentry,
  admin_pin_hash
)
values (
  '00000000-0000-4000-8000-000000000001',
  'Keystone Executive Forum 2026',
  'Private Founders & Partners Briefing',
  '2026-12-18',
  '18:30',
  'The Athenaeum Pavilion',
  '420 Mercer Street, Suite 4B, New York, NY',
  'Government photo ID required · Single-entry non-transferable QR pass',
  false,
  encode(digest('PASS-2026', 'sha256'), 'hex')
)
on conflict (id) do nothing;

insert into public.passes (
  event_id,
  pass_code,
  full_name,
  pass_tier,
  age_group_or_tag,
  phone,
  internal_notes,
  entry_done,
  entry_at,
  exit_done,
  exit_at,
  is_revoked
)
values
  ('00000000-0000-4000-8000-000000000001', 'PL-8X94K2', 'Elena Vance', 'VIP', 'Keynote Speaker', '+1 (212) 555-0142', 'Escort to green room on arrival', false, null, false, null, false),
  ('00000000-0000-4000-8000-000000000001', 'PL-94A7X2', 'Marcus Chen', 'Standard', 'Partner Track', '+1 (415) 555-0198', 'Confirmed dietary note: vegetarian', true, now() - interval '42 minutes', false, null, false),
  ('00000000-0000-4000-8000-000000000001', 'PL-3K7M9P', 'Priya Nair', 'VIP', 'Board Advisory', '+1 (646) 555-0174', 'Reserved front row seating', true, now() - interval '28 minutes', false, null, false),
  ('00000000-0000-4000-8000-000000000001', 'PL-5T2W8N', 'Julian Brooks', 'Crew', 'AV Lead · Backstage', '+1 (917) 555-0115', 'Load-in complete at 16:00', true, now() - interval '115 minutes', true, now() - interval '14 minutes', false),
  ('00000000-0000-4000-8000-000000000001', 'PL-6H4R9C', 'Sophia Lindqvist', 'Standard', '18+ Verified', '+1 (312) 555-0163', 'Requested printed receipt at desk', false, null, false, null, false),
  ('00000000-0000-4000-8000-000000000001', 'PL-2D8V4Q', 'Devon Alverez', 'Standard', null, '+1 (206) 555-0181', 'Waitlist promotion', false, null, false, null, false),
  ('00000000-0000-4000-8000-000000000001', 'PL-7M3J5Y', 'Hannah Takahashi', 'VIP', 'Press & Editorial', '+1 (617) 555-0129', 'Pass revoked — duplicate issuance cancelled', false, null, false, null, true),
  ('00000000-0000-4000-8000-000000000001', 'PL-4P9Z6B', 'Omar Farooq', 'Crew', 'Gate Operations', '+1 (305) 555-0154', 'North entrance scanner lead', true, now() - interval '65 minutes', false, null, false)
on conflict (pass_code) do nothing;
