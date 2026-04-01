import { useState, useEffect, useCallback } from "react";
import { supabase } from "@/integrations/supabase/client";
import { formatResetTime, DEFAULT_QUOTAS, type QuotaInfo } from "@/lib/quota-store";

/**
 * Hook that fetches quota info from the server for a given provider.
 * Polls every 30 seconds and after each lookup completes.
 */
export function useQuota(providerId: string) {
  const [quota, setQuota] = useState<QuotaInfo>(() => DEFAULT_QUOTAS[providerId] ?? DEFAULT_QUOTAS.virustotal);

  const fetchQuota = useCallback(async () => {
    try {
      const { data, error } = await supabase.functions.invoke("get-quota", {
        body: null,
        method: "GET",
      });
      if (error || !data?.quotas) return;

      const match = (data.quotas as QuotaInfo[]).find((q) => q.provider_id === providerId);
      if (match) setQuota(match);
    } catch {
      // Silently fail — keep showing last known or default
    }
  }, [providerId]);

  useEffect(() => {
    fetchQuota();
    const interval = setInterval(fetchQuota, 30_000);
    return () => clearInterval(interval);
  }, [fetchQuota]);

  return {
    limit: quota.rate_limit,
    remaining: quota.remaining,
    resetEpoch: quota.reset_epoch,
    resetTimeFormatted: formatResetTime(quota.reset_epoch),
    refetch: fetchQuota,
  };
}
