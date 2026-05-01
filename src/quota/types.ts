/** Server-side quota types & helpers for the UI. */

export interface QuotaInfo {
  provider_id: string;
  rate_limit: number;
  remaining: number;
  reset_epoch: number;
}

/** Format time until midnight UTC. */
export function formatResetTime(): string {
  const now = new Date();
  const midnightUTC = new Date(Date.UTC(
    now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() + 1, 0, 0, 0
  ));
  const diffMs = midnightUTC.getTime() - now.getTime();
  if (diffMs <= 0) return "Soon";
  const hours = Math.floor(diffMs / 3_600_000);
  const minutes = Math.floor((diffMs % 3_600_000) / 60_000);
  return hours > 0 ? `Resets in ${hours}h ${minutes}m` : `Resets in ${minutes}m`;
}
