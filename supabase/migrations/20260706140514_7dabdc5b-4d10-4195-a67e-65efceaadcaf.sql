
REVOKE EXECUTE ON FUNCTION public.decrement_quota(text) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.decrement_quota(text) TO service_role;
