import { updateQuotaFromHeaders, decrementQuota } from "@/lib/quota-store";

const SUPABASE_URL = import.meta.env.VITE_SUPABASE_URL;
const SUPABASE_ANON_KEY = import.meta.env.VITE_SUPABASE_PUBLISHABLE_KEY;

const VT_BATCH_SIZE = 4;
const VT_BATCH_DELAY_MS = 60_000;
const RETRY_DELAY_MS = 10_000;
const MAX_RETRIES = 3;

/** Only VirusTotal needs rate limiting */
const RATE_LIMITED_FUNCTIONS = new Set(["lookup-hashes"]);
const CACHE_TTL_MS = 24 * 60 * 60 * 1000; // 24 hours

/** Map edge function names to provider IDs for quota tracking */
const FUNCTION_TO_PROVIDER: Record<string, string> = {
  "lookup-hashes": "virustotal",
  "lookup-abuseipdb": "abuseipdb",
};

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
  /** Called with unique completed count, unique total, and the results mapped back to original order */
  onProgress: (completed: number, total: number, results: T[], originalValues: string[]) => void;
  onComplete: (results: T[], quotaExceeded: boolean, originalValues: string[]) => void;
  onError: (error: string) => void;
}

async function singleLookup(
  edgeFunction: string,
  type: string,
  value: string,
  retries = 0
): Promise<any> {
  const providerId = FUNCTION_TO_PROVIDER[edgeFunction];

  try {
    const url = `${SUPABASE_URL}/functions/v1/${edgeFunction}`;
    const res = await fetch(url, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Authorization": `Bearer ${SUPABASE_ANON_KEY}`,
        "apikey": SUPABASE_ANON_KEY,
      },
      body: JSON.stringify({ type, value }),
    });

    // Extract rate-limit headers and update quota store
    if (providerId) {
      const rateHeaders: Record<string, string> = {};
      for (const header of ["X-RateLimit-Limit", "X-RateLimit-Remaining", "X-RateLimit-Reset"]) {
        const val = res.headers.get(header);
        if (val) rateHeaders[header] = val;
      }
      if (Object.keys(rateHeaders).length > 0) {
        updateQuotaFromHeaders(providerId, rateHeaders);
      } else {
        // No headers from API — just decrement optimistically
        decrementQuota(providerId);
      }
    }

    if (!res.ok) {
      throw new Error(`Edge function error (${res.status})`);
    }

    const data = await res.json();
    return data.result;
  } catch (e: any) {
    if (retries < MAX_RETRIES) {
      await new Promise((r) => setTimeout(r, RETRY_DELAY_MS));
      return singleLookup(edgeFunction, type, value, retries + 1);
    }
    return { input: value, error: String(e) };
  }
}

export function stopLookup() {
  (window as any).__lookupAborted = true;
}

/**
 * Maps unique results back to the original (possibly duplicate) input list.
 */
function mapResultsToOriginal<T extends { input: string }>(
  originalValues: string[],
  resultsMap: Record<string, T>
): T[] {
  return originalValues.map((v) => resultsMap[v]).filter(Boolean);
}

export async function startLookup<T extends { input: string }>(
  type: string,
  originalValues: string[],
  storageKey: string,
  edgeFunction: string,
  callbacks: LookupCallbacks<T>
) {
  (window as any).__lookupAborted = false;

  const cache = getCache<T>(storageKey);
  // Deduplicate for API calls
  const unique = [...new Set(originalValues.map((v) => v.trim()).filter(Boolean))];

  // Check for saved state (resume)
  let state = loadState<T>(storageKey);
  if (state && state.pending.length > 0) {
    // Resume
  } else {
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
  callbacks.onProgress(
    state.completed.length,
    total,
    mapResultsToOriginal(originalValues, state.results),
    originalValues
  );

  let quotaExceeded = false;

  const isRateLimited = RATE_LIMITED_FUNCTIONS.has(edgeFunction);
  const batchSize = isRateLimited ? VT_BATCH_SIZE : state.pending.length;

  while (state.pending.length > 0) {
    if ((window as any).__lookupAborted) return;

    const batch = state.pending.slice(0, batchSize);

    for (const item of batch) {
      if ((window as any).__lookupAborted) return;

      const result = await singleLookup(edgeFunction, type, item);

      if (result.error === "QUOTA_EXCEEDED") {
        quotaExceeded = true;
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
        mapResultsToOriginal(originalValues, state.results),
        originalValues
      );
    }

    if (quotaExceeded) break;

    if (state.pending.length > 0 && isRateLimited) {
      await new Promise((r) => setTimeout(r, VT_BATCH_DELAY_MS));
    }
  }

  clearState(storageKey);
  callbacks.onComplete(
    mapResultsToOriginal(originalValues, state.results),
    quotaExceeded,
    originalValues
  );
}
