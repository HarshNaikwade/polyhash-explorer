/** Per-edge-function 24h cache (localStorage). */

const TTL_MS = 24 * 60 * 60 * 1000;

interface CacheEntry<T> {
  timestamp: number;
  data: T;
}

function cacheKey(storageKey: string, edgeFunction: string): string {
  return `${storageKey}__${edgeFunction}_cache`;
}

export function readCache<T>(storageKey: string, edgeFunction: string): Map<string, T> {
  const out = new Map<string, T>();
  try {
    const raw = localStorage.getItem(cacheKey(storageKey, edgeFunction));
    if (!raw) return out;
    const parsed = JSON.parse(raw) as Record<string, CacheEntry<T>>;
    const now = Date.now();
    for (const [k, v] of Object.entries(parsed)) {
      if (now - v.timestamp < TTL_MS) out.set(k, v.data);
    }
  } catch { /* ignore */ }
  return out;
}

export function writeCache<T>(storageKey: string, edgeFunction: string, key: string, data: T) {
  try {
    const k = cacheKey(storageKey, edgeFunction);
    const raw = localStorage.getItem(k);
    const parsed: Record<string, CacheEntry<T>> = raw ? JSON.parse(raw) : {};
    parsed[key] = { timestamp: Date.now(), data };
    localStorage.setItem(k, JSON.stringify(parsed));
  } catch { /* ignore quota errors */ }
}
