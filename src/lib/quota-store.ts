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

/** Calculate time remaining until midnight UTC and format it. */
export function formatResetTime(_resetEpoch?: number): string {
  const now = new Date();
  const midnightUTC = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() + 1, 0, 0, 0));
  const diffMs = midnightUTC.getTime() - now.getTime();

  if (diffMs <= 0) return "Soon";

  const hours = Math.floor(diffMs / (1000 * 60 * 60));
  const minutes = Math.floor((diffMs % (1000 * 60 * 60)) / (1000 * 60));

  if (hours > 0) {
    return `Resets in ${hours}h ${minutes}m`;
  }
  return `Resets in ${minutes}m`;
}
