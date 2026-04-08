CREATE POLICY "deny_all_non_service" ON public.api_quotas
  AS RESTRICTIVE
  FOR ALL
  TO public
  USING (false)
  WITH CHECK (false);