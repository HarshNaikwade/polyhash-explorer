-- Atomic quota decrement: avoids the read-then-write race in the edge functions
-- where concurrent requests could lose updates to api_quotas.remaining.
CREATE OR REPLACE FUNCTION public.decrement_quota(p_provider_id TEXT)
RETURNS INTEGER
LANGUAGE sql
SECURITY DEFINER
SET search_path = public
AS $$
  UPDATE api_quotas
  SET remaining = GREATEST(remaining - 1, 0),
      updated_at = now()
  WHERE provider_id = p_provider_id
  RETURNING remaining;
$$;

-- Only edge functions (service role) may call this; never anonymous clients.
REVOKE EXECUTE ON FUNCTION public.decrement_quota(TEXT) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.decrement_quota(TEXT) TO service_role;
