import { supabase } from "@/integrations/supabase/client";

const BATCH_SIZE = 4;
const BATCH_DELAY_MS = 60_000;
const RETRY_DELAY_MS = 10_000;
const MAX_RETRIES = 3;
const CACHE_TTL_MS = 24 * 60 * 60 * 1000; // 24 hours

interface CacheEntry<T> {
  timestamp: number;
  data: T;
}

interface QueueState<T> {
  completed: string[];
  pending: string[];
  results: Record<string, T>;
}

function getCache<T>(storageKey: string): Record<string, CacheEntry<T>> {
  try {
    const raw = localStorage.getItem(storageKey + "_cache");
    if (!raw) return {};
    const parsed = JSON.parse(raw);
    const now = Date.now();
    // Prune expired entries
    const valid: Record<string, CacheEntry<T>> = {};
    for (const [k, v] of Object.entries(parsed)) {
      const entry = v as CacheEntry<T>;
      if (now - entry.timestamp < CACHE_TTL_MS) {
        valid[k] = entry;
      }
    }
    return valid;
  } catch {
    return {};
  }
}

function setCache<T>(storageKey: string, key: string, data: T) {
  const cache = getCache<T>(storageKey);
  cache[key] = { timestamp: Date.now(), data };
  try {
    localStorage.setItem(storageKey + "_cache", JSON.stringify(cache));
  } catch { }
}

function loadState<T>(storageKey: string): QueueState<T> | null {
  try {
    const raw = localStorage.getItem(storageKey);
    if (!raw) return null;
    return JSON.parse(raw);
  } catch {
    return null;
  }
}

function saveState<T>(storageKey: string, state: QueueState<T>) {
  try {
    localStorage.setItem(storageKey, JSON.stringify(state));
  } catch { }
}

function clearState(storageKey: string) {
  try {
    localStorage.removeItem(storageKey);
  } catch { }
}

export interface LookupCallbacks<T> {
  onProgress: (completed: number, total: number, results: T[]) => void;
  onComplete: (results: T[], quotaExceeded: boolean) => void;
  onError: (error: string) => void;
}

async function singleLookup(
  type: "hash" | "ip",
  value: string,
  retries = 0
): Promise<any> {
  try {
    const { data, error } = await supabase.functions.invoke("lookup-hashes", {
      body: { type, value },
    });
    if (error) throw error;
    return data.result;
  } catch (e: any) {
    if (retries < MAX_RETRIES) {
      await new Promise((r) => setTimeout(r, RETRY_DELAY_MS));
      return singleLookup(type, value, retries + 1);
    }
    return { input: value, error: String(e) };
  }
}

export function stopLookup() {
  (window as any).__lookupAborted = true;
}

export async function startLookup<T>(
  type: "hash" | "ip",
  values: string[],
  storageKey: string,
  callbacks: LookupCallbacks<T>
) {
  (window as any).__lookupAborted = false;

  const cache = getCache<T>(storageKey);
  const unique = [...new Set(values.map((v) => v.trim()).filter(Boolean))];

  // Check for saved state (resume)
  let state = loadState<T>(storageKey);
  if (state && state.pending.length > 0) {
    // Resume - keep completed results and pending
  } else {
    // Fresh start - check cache for already resolved items
    const completed: string[] = [];
    const pending: string[] = [];
    const results: Record<string, T> = {};
    for (const v of unique) {
      if (cache[v]) {
        completed.push(v);
        results[v] = cache[v].data;
      } else {
        pending.push(v);
      }
    }
    state = { completed, pending, results };
    saveState(storageKey, state);
  }

  const total = state.completed.length + state.pending.length;
  // Report initial progress with cached results
  callbacks.onProgress(
    state.completed.length,
    total,
    Object.values(state.results)
  );

  let quotaExceeded = false;

  while (state.pending.length > 0) {
    if ((window as any).__lookupAborted) return;

    const batch = state.pending.slice(0, BATCH_SIZE);

    for (const item of batch) {
      if ((window as any).__lookupAborted) return;

      const result = await singleLookup(type, item);

      if (result.error === "QUOTA_EXCEEDED") {
        quotaExceeded = true;
        // Don't remove from pending - can retry later
        break;
      }

      state.completed.push(item);
      state.pending = state.pending.filter((p) => p !== item);
      state.results[item] = result as T;
      setCache(storageKey, item, result as T);
      saveState(storageKey, state);

      callbacks.onProgress(
        state.completed.length,
        total,
        Object.values(state.results)
      );
    }

    if (quotaExceeded) break;

    // Wait between batches if more pending
    if (state.pending.length > 0) {
      await new Promise((r) => setTimeout(r, BATCH_DELAY_MS));
    }
  }

  clearState(storageKey);
  callbacks.onComplete(Object.values(state.results), quotaExceeded);
}
