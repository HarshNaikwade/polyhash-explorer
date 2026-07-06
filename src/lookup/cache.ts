/** Per-edge-function 24h cache (localStorage). */

const TTL_MS = 24 * 60 * 60 * 1000;

interface CacheEntry<T> {
  timestamp: number;
  data: T;
}

function cacheKey(storageKey: string, edgeFunction: string): string {
  return `${storageKey}__${edgeFunction}_cache`;
}

/**
 * Loads the cache once, then serves reads from memory and writes through to
 * localStorage — avoids re-parsing the whole blob on every write.
 * Errored results are never cached, so failed lookups can be retried.
 */
export class ResultCache<T extends { error?: string | null }> {
  private key: string;
  private entries: Record<string, CacheEntry<T>> = {};

  constructor(storageKey: string, edgeFunction: string) {
    this.key = cacheKey(storageKey, edgeFunction);
    try {
      const raw = localStorage.getItem(this.key);
      if (raw) {
        const parsed = JSON.parse(raw) as Record<string, CacheEntry<T>>;
        const now = Date.now();
        for (const [k, v] of Object.entries(parsed)) {
          // Drop expired entries and errored entries persisted by older versions
          if (now - v.timestamp < TTL_MS && !v.data?.error) this.entries[k] = v;
        }
      }
    } catch { /* ignore */ }
  }

  get(key: string): T | undefined {
    return this.entries[key]?.data;
  }

  set(key: string, data: T) {
    if (data?.error) return;
    this.entries[key] = { timestamp: Date.now(), data };
    try {
      localStorage.setItem(this.key, JSON.stringify(this.entries));
    } catch { /* ignore quota errors */ }
  }
}
