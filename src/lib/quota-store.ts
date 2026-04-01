/**
 * Tracks daily API quota per provider — reads from server-side database.
 */

export interface QuotaInfo {
  provider_id: string;
  rate_limit: number;
  remaining: number;
  reset_epoch: number;
}

/** Default quotas shown before the first server response */
export const DEFAULT_QUOTAS: Record<string, QuotaInfo> = {
  virustotal: { provider_id: "virustotal", rate_limit: 500, remaining: 500, reset_epoch: 0 },
  abuseipdb: { provider_id: "abuseipdb", rate_limit: 1000, remaining: 1000, reset_epoch: 0 },
};

/** Format reset time as a human-readable string. */
export function formatResetTime(resetEpoch: number): string {
  if (!resetEpoch || resetEpoch === 0) return "Unknown";
  const date = new Date(resetEpoch * 1000);
  const now = Date.now();
  const diffMs = date.getTime() - now;

  if (diffMs <= 0) return "Soon";

  const hours = Math.floor(diffMs / (1000 * 60 * 60));
  const minutes = Math.floor((diffMs % (1000 * 60 * 60)) / (1000 * 60));

  if (hours > 0) {
    return `Resets in ${hours}h ${minutes}m`;
  }
  return `Resets in ${minutes}m`;
}
