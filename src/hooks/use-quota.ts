import { useState, useEffect } from "react";
import { getQuota, formatResetTime, type QuotaInfo } from "@/lib/quota-store";

/**
 * Hook that polls quota info for a given provider from localStorage.
 * Updates every 10 seconds to keep the reset countdown fresh.
 */
export function useQuota(providerId: string) {
  const [quota, setQuota] = useState<QuotaInfo>(() => getQuota(providerId));

  useEffect(() => {
    // Re-read immediately on provider change
    setQuota(getQuota(providerId));

    const interval = setInterval(() => {
      setQuota(getQuota(providerId));
    }, 10_000);

    // Also listen for storage events (same-tab updates)
    const onStorage = () => setQuota(getQuota(providerId));
    window.addEventListener("storage", onStorage);

    return () => {
      clearInterval(interval);
      window.removeEventListener("storage", onStorage);
    };
  }, [providerId]);

  return {
    ...quota,
    resetTimeFormatted: formatResetTime(quota.resetEpoch),
  };
}
