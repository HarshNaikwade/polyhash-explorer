
CREATE TABLE public.api_quotas (
  provider_id TEXT PRIMARY KEY,
  rate_limit INTEGER NOT NULL DEFAULT 0,
  remaining INTEGER NOT NULL DEFAULT 0,
  reset_epoch BIGINT NOT NULL DEFAULT 0,
  updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now()
);

-- Seed default values
INSERT INTO public.api_quotas (provider_id, rate_limit, remaining, reset_epoch)
VALUES
  ('virustotal', 500, 500, 0),
  ('abuseipdb', 1000, 1000, 0);

-- No RLS needed - this is project-level shared state accessed only via edge functions
ALTER TABLE public.api_quotas ENABLE ROW LEVEL SECURITY;

-- Allow edge functions (service role) full access, no public access
CREATE POLICY "Service role full access" ON public.api_quotas
  FOR ALL USING (true) WITH CHECK (true);
