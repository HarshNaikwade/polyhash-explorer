/**
 * Tracks daily API quota (remaining requests + reset time) per provider.
 * Persisted in localStorage so it survives page reloads.
 */

const STORAGE_KEY = "apiQuotaStore";

export interface QuotaInfo {
  limit: number;
  remaining: number;
  /** Epoch seconds when the quota resets */
  resetEpoch: number;
}

interface StoredQuota {
  [providerId: string]: QuotaInfo;
}

/** Default quotas shown before the first API response */
export const DEFAULT_QUOTAS: Record<string, QuotaInfo> = {
  virustotal: { limit: 500, remaining: 500, resetEpoch: 0 },
  abuseipdb: { limit: 1000, remaining: 1000, resetEpoch: 0 },
};

function load(): StoredQuota {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw) return {};
    const parsed: StoredQuota = JSON.parse(raw);

    // Invalidate entries whose reset time has already passed
    const now = Math.floor(Date.now() / 1000);
    for (const [key, q] of Object.entries(parsed)) {
      if (q.resetEpoch > 0 && q.resetEpoch < now) {
        delete parsed[key];
      }
    }
    return parsed;
  } catch {
    return {};
  }
}

function save(store: StoredQuota) {
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(store));
  } catch { }
}

/** Get current quota info for a provider (returns default if none stored). */
export function getQuota(providerId: string): QuotaInfo {
  const store = load();
  return store[providerId] ?? DEFAULT_QUOTAS[providerId] ?? { limit: 0, remaining: 0, resetEpoch: 0 };
}

/** Update quota from API response headers forwarded by the edge function. */
export function updateQuotaFromHeaders(providerId: string, headers: Record<string, string>) {
  const limit = headers["X-RateLimit-Limit"] || headers["x-ratelimit-limit"];
  const remaining = headers["X-RateLimit-Remaining"] || headers["x-ratelimit-remaining"];
  const reset = headers["X-RateLimit-Reset"] || headers["x-ratelimit-reset"];

  if (!remaining && !limit) return; // No quota headers present

  const store = load();
  const current = store[providerId] ?? DEFAULT_QUOTAS[providerId] ?? { limit: 0, remaining: 0, resetEpoch: 0 };

  store[providerId] = {
    limit: limit ? parseInt(limit, 10) : current.limit,
    remaining: remaining ? parseInt(remaining, 10) : current.remaining,
    resetEpoch: reset ? parseInt(reset, 10) : current.resetEpoch,
  };

  save(store);
}

/** Decrement remaining count locally (optimistic update between requests). */
export function decrementQuota(providerId: string) {
  const store = load();
  const current = store[providerId] ?? DEFAULT_QUOTAS[providerId];
  if (!current) return;
  store[providerId] = { ...current, remaining: Math.max(0, current.remaining - 1) };
  save(store);
}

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
