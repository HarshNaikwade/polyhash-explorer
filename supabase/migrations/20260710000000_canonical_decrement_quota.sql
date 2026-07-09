-- Converge decrement_quota to one canonical definition.
--
-- History: 20260706000000 created it with RETURNS integer, then
-- 20260706140459 recreated it with RETURNS void — which variant is live
-- depends on which migrations a given environment actually ran. This
-- migration makes every environment identical. Callers only check the
-- error field of the RPC, so the return type change is safe.
DROP FUNCTION IF EXISTS public.decrement_quota(text);

CREATE FUNCTION public.decrement_quota(p_provider_id text)
RETURNS integer
LANGUAGE sql
SECURITY DEFINER
SET search_path = public
AS $$
  UPDATE public.api_quotas
     SET remaining = GREATEST(remaining - 1, 0),
         updated_at = now()
   WHERE provider_id = p_provider_id
   RETURNING remaining;
$$;

-- Only edge functions (service role) may call this; never anonymous clients.
REVOKE EXECUTE ON FUNCTION public.decrement_quota(text) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.decrement_quota(text) TO service_role;
