import { useState, useEffect, useCallback } from "react";
import { supabase } from "@/integrations/supabase/client";
import { formatResetTime, type QuotaInfo } from "@/quota/types";

/**
 * Fetches & polls per-provider quota every 30s. Shows loading until first response.
 */
export function useQuota(providerId: string) {
  const [quota, setQuota] = useState<QuotaInfo | null>(null);
  const [loading, setLoading] = useState(true);

  const fetchQuota = useCallback(async () => {
    try {
      const { data, error } = await supabase.functions.invoke("get-quota", {
        body: null,
        method: "GET",
      });
      if (error || !data?.quotas) return;
      const match = (data.quotas as QuotaInfo[]).find((q) => q.provider_id === providerId);
      if (match) setQuota(match);
    } catch { /* keep last known */ }
    finally { setLoading(false); }
  }, [providerId]);

  useEffect(() => {
    setLoading(true);
    setQuota(null);
    fetchQuota();
    const interval = setInterval(fetchQuota, 30_000);
    return () => clearInterval(interval);
  }, [fetchQuota]);

  return {
    loading,
    /** False for keyless providers (or before any data): no quota row exists. */
    tracked: quota !== null,
    limit: quota?.rate_limit ?? 0,
    remaining: quota?.remaining ?? 0,
    resetEpoch: quota?.reset_epoch ?? 0,
    resetTimeFormatted: quota ? formatResetTime() : "",
    refetch: fetchQuota,
  };
}
