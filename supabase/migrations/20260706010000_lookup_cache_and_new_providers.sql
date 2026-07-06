-- Shared server-side result cache: one provider API call serves every user,
-- instead of each browser paying for its own lookup of the same indicator.
CREATE TABLE public.lookup_cache (
  provider_id TEXT NOT NULL,
  lookup_type TEXT NOT NULL,
  indicator TEXT NOT NULL,
  result JSONB NOT NULL,
  fetched_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now(),
  PRIMARY KEY (provider_id, lookup_type, indicator)
);

ALTER TABLE public.lookup_cache ENABLE ROW LEVEL SECURITY;

-- Accessed only via edge functions (service role); no anonymous access.
CREATE POLICY "deny_all_non_service_cache" ON public.lookup_cache
  AS RESTRICTIVE
  FOR ALL
  TO public
  USING (false)
  WITH CHECK (false);

-- Supports future TTL cleanup jobs
CREATE INDEX idx_lookup_cache_fetched_at ON public.lookup_cache (fetched_at);

-- Quota tracking rows for the new keyed providers.
-- (CIRCL hashlookup and Shodan InternetDB are keyless with no tracked quota.)
INSERT INTO public.api_quotas (provider_id, rate_limit, remaining, reset_epoch)
VALUES
  ('otx', 10000, 10000, 0),
  ('malwarebazaar', 1000, 1000, 0),
  ('urlhaus', 1000, 1000, 0),
  ('greynoise', 50, 50, 0)
ON CONFLICT (provider_id) DO NOTHING;
