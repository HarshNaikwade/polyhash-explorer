-- Machine API (sanitize / enrich / STIX / TAXII): per-client API keys,
-- per-key rate limiting, and the derived threat-intel indicator store.

create extension if not exists pgcrypto;

-- ============ Per-client API keys ============
-- Only the SHA-256 hash of a key is stored; plaintext is shown once at creation.
create table if not exists public.api_keys (
  id uuid primary key default gen_random_uuid(),
  name text not null unique,
  key_hash text not null unique,
  rate_limit_per_min integer not null default 120,
  revoked boolean not null default false,
  created_at timestamptz not null default now(),
  last_used_at timestamptz
);

alter table public.api_keys enable row level security;
-- No policies: table is service-role only.

-- ============ Per-key rate limiting (fixed 1-minute windows) ============
create table if not exists public.api_rate_counters (
  key_id uuid not null references public.api_keys(id) on delete cascade,
  window_start timestamptz not null,
  count integer not null default 0,
  primary key (key_id, window_start)
);

alter table public.api_rate_counters enable row level security;

-- Atomically bump this key's counter for the current minute and return the new
-- count; callers compare it against api_keys.rate_limit_per_min.
create or replace function public.bump_api_rate(p_key_id uuid)
returns integer
language plpgsql
security definer
set search_path = public
as $$
declare
  v_count integer;
begin
  insert into api_rate_counters (key_id, window_start, count)
  values (p_key_id, date_trunc('minute', now()), 1)
  on conflict (key_id, window_start)
  do update set count = api_rate_counters.count + 1
  returning count into v_count;

  -- Opportunistic cleanup of stale windows for this key
  delete from api_rate_counters
  where key_id = p_key_id and window_start < now() - interval '10 minutes';

  return v_count;
end;
$$;

revoke execute on function public.bump_api_rate(uuid) from public, anon, authenticated;
-- The edge functions call this via PostgREST as service_role, which needs an
-- explicit grant once the PUBLIC default is revoked.
grant execute on function public.bump_api_rate(uuid) to service_role;

-- ============ Derived threat-intel indicators ============
-- Aggregated verdicts computed from lookup_cache. first_seen is immutable and
-- serves as the TAXII date_added, so incremental pulls stay stable.
create table if not exists public.intel_indicators (
  stix_id text primary key,
  indicator text not null,
  lookup_type text not null,
  verdict text not null check (verdict in ('malicious', 'suspicious')),
  confidence integer not null check (confidence between 0 and 100),
  sources jsonb not null default '[]'::jsonb,
  first_seen timestamptz not null default now(),
  last_seen timestamptz not null default now(),
  modified_at timestamptz not null default now(),
  unique (lookup_type, indicator)
);

create index if not exists intel_indicators_first_seen_idx
  on public.intel_indicators (first_seen, stix_id);

alter table public.intel_indicators enable row level security;

-- Watermark so the TAXII/STIX endpoints only re-aggregate lookup_cache rows
-- fetched since the last sync.
create table if not exists public.intel_sync_state (
  id boolean primary key default true check (id),
  synced_through timestamptz not null default 'epoch'
);

alter table public.intel_sync_state enable row level security;

insert into public.intel_sync_state (id) values (true) on conflict do nothing;

-- ============ Key management (run from the SQL editor) ============
-- select create_api_key('splunk-soar');          → returns the key ONCE
-- select create_api_key('sentinel-taxii', 60);   → custom rate limit
create or replace function public.create_api_key(p_name text, p_rate_limit integer default 120)
returns text
language plpgsql
security definer
set search_path = public
as $$
declare
  v_key text;
begin
  v_key := 'phx_' || encode(gen_random_bytes(24), 'hex');
  insert into api_keys (name, key_hash, rate_limit_per_min)
  values (p_name, encode(digest(v_key, 'sha256'), 'hex'), p_rate_limit);
  return v_key;
end;
$$;

create or replace function public.revoke_api_key(p_name text)
returns boolean
language plpgsql
security definer
set search_path = public
as $$
declare
  v_found boolean;
begin
  update api_keys set revoked = true where name = p_name
  returning true into v_found;
  return coalesce(v_found, false);
end;
$$;

revoke execute on function public.create_api_key(text, integer) from public, anon, authenticated;
revoke execute on function public.revoke_api_key(text) from public, anon, authenticated;
