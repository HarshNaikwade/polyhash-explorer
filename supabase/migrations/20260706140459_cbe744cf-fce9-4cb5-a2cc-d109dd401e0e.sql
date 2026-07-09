
-- Shared result cache
CREATE TABLE IF NOT EXISTS public.lookup_cache (
  provider_id text NOT NULL,
  lookup_type text NOT NULL,
  indicator text NOT NULL,
  result jsonb NOT NULL,
  fetched_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (provider_id, lookup_type, indicator)
);

GRANT ALL ON public.lookup_cache TO service_role;

ALTER TABLE public.lookup_cache ENABLE ROW LEVEL SECURITY;

CREATE POLICY "deny_all_non_service" ON public.lookup_cache
  AS RESTRICTIVE FOR ALL TO public USING (false) WITH CHECK (false);

CREATE INDEX IF NOT EXISTS lookup_cache_fetched_at_idx ON public.lookup_cache (fetched_at);

-- Seed quota rows for new providers
INSERT INTO public.api_quotas (provider_id, rate_limit, remaining, reset_epoch, updated_at)
VALUES
  ('otx',           10000, 10000, 0, now()),
  ('malwarebazaar', 1000,  1000,  0, now()),
  ('urlhaus',       1000,  1000,  0, now()),
  ('greynoise',     50,    50,    0, now())
ON CONFLICT (provider_id) DO NOTHING;

-- Atomic quota decrement used by edge functions.
-- 20260706000000 already created this function with RETURNS integer, and
-- Postgres rejects changing a return type via CREATE OR REPLACE (42P13) —
-- drop first so this migration replays cleanly on a fresh database.
DROP FUNCTION IF EXISTS public.decrement_quota(text);

CREATE OR REPLACE FUNCTION public.decrement_quota(p_provider_id text)
RETURNS void
LANGUAGE sql
SECURITY DEFINER
SET search_path = public
AS $$
  UPDATE public.api_quotas
     SET remaining = GREATEST(0, remaining - 1),
         updated_at = now()
   WHERE provider_id = p_provider_id;
$$;
