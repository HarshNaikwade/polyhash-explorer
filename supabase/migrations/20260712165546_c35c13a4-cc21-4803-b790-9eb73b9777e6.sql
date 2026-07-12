create extension if not exists pgcrypto;

create table if not exists public.api_keys (
  id uuid primary key default gen_random_uuid(),
  name text not null unique,
  key_hash text not null unique,
  rate_limit_per_min integer not null default 120,
  revoked boolean not null default false,
  created_at timestamptz not null default now(),
  last_used_at timestamptz
);
grant all on public.api_keys to service_role;
alter table public.api_keys enable row level security;

create table if not exists public.api_rate_counters (
  key_id uuid not null references public.api_keys(id) on delete cascade,
  window_start timestamptz not null,
  count integer not null default 0,
  primary key (key_id, window_start)
);
grant all on public.api_rate_counters to service_role;
alter table public.api_rate_counters enable row level security;

create or replace function public.bump_api_rate(p_key_id uuid)
returns integer language plpgsql security definer set search_path = public as $$
declare v_count integer;
begin
  insert into api_rate_counters (key_id, window_start, count)
  values (p_key_id, date_trunc('minute', now()), 1)
  on conflict (key_id, window_start)
  do update set count = api_rate_counters.count + 1
  returning count into v_count;
  delete from api_rate_counters where key_id = p_key_id and window_start < now() - interval '10 minutes';
  return v_count;
end; $$;
revoke execute on function public.bump_api_rate(uuid) from public, anon, authenticated;
grant execute on function public.bump_api_rate(uuid) to service_role;

create table if not exists public.intel_indicators (
  stix_id text primary key,
  indicator text not null,
  lookup_type text not null,
  verdict text not null check (verdict in ('malicious','suspicious')),
  confidence integer not null check (confidence between 0 and 100),
  sources jsonb not null default '[]'::jsonb,
  first_seen timestamptz not null default now(),
  last_seen timestamptz not null default now(),
  modified_at timestamptz not null default now(),
  unique (lookup_type, indicator)
);
create index if not exists intel_indicators_first_seen_idx on public.intel_indicators (first_seen, stix_id);
grant all on public.intel_indicators to service_role;
alter table public.intel_indicators enable row level security;

create table if not exists public.intel_sync_state (
  id boolean primary key default true check (id),
  synced_through timestamptz not null default 'epoch'
);
grant all on public.intel_sync_state to service_role;
alter table public.intel_sync_state enable row level security;
insert into public.intel_sync_state (id) values (true) on conflict do nothing;

create or replace function public.create_api_key(p_name text, p_rate_limit integer default 120)
returns text language plpgsql security definer set search_path = public as $$
declare v_key text;
begin
  v_key := 'phx_' || encode(gen_random_bytes(24), 'hex');
  insert into api_keys (name, key_hash, rate_limit_per_min)
  values (p_name, encode(digest(v_key, 'sha256'), 'hex'), p_rate_limit);
  return v_key;
end; $$;

create or replace function public.revoke_api_key(p_name text)
returns boolean language plpgsql security definer set search_path = public as $$
declare v_found boolean;
begin
  update api_keys set revoked = true where name = p_name returning true into v_found;
  return coalesce(v_found, false);
end; $$;

revoke execute on function public.create_api_key(text, integer) from public, anon, authenticated;
revoke execute on function public.revoke_api_key(text) from public, anon, authenticated;