import { supabase } from "@/integrations/supabase/client";

const VT_BATCH_SIZE = 4;
const VT_BATCH_DELAY_MS = 60_000;
const RETRY_DELAY_MS = 10_000;
const MAX_RETRIES = 3;

/** Only VirusTotal needs rate limiting */
const RATE_LIMITED_FUNCTIONS = new Set(["lookup-hashes"]);
const CACHE_TTL_MS = 24 * 60 * 60 * 1000; // 24 hours

let activeAbortController: AbortController | null = null;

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
  onProgress: (completed: number, total: number, results: T[], originalValues: string[]) => void;
  onComplete: (results: T[], quotaExceeded: boolean, originalValues: string[]) => void;
  onError: (error: string) => void;
}

async function singleLookup(
  edgeFunction: string,
  type: string,
  value: string,
  signal: AbortSignal,
  retries = 0
): Promise<any> {
  try {
    if (signal.aborted) throw new DOMException("Aborted", "AbortError");

    const { data, error } = await supabase.functions.invoke(edgeFunction, {
      body: { type, value },
    });
    if (signal.aborted) throw new DOMException("Aborted", "AbortError");
    if (error) throw error;
    return data.result;
  } catch (e: any) {
    if (e.name === "AbortError" || signal.aborted) throw e;
    if (retries < MAX_RETRIES) {
      await new Promise((r) => {
        const t = setTimeout(r, RETRY_DELAY_MS);
        signal.addEventListener("abort", () => { clearTimeout(t); r(undefined); }, { once: true });
      });
      if (signal.aborted) throw new DOMException("Aborted", "AbortError");
      return singleLookup(edgeFunction, type, value, signal, retries + 1);
    }
    return { input: value, error: String(e) };
  }
}

export function stopLookup() {
  if (activeAbortController) {
    activeAbortController.abort();
    activeAbortController = null;
  }
}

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
  // Abort any previous lookup
  if (activeAbortController) {
    activeAbortController.abort();
  }
  const abortController = new AbortController();
  activeAbortController = abortController;
  const signal = abortController.signal;

  // Scope cache per edge-function so different providers don't share cached payloads
  const cacheKey = `${storageKey}__${edgeFunction}`;
  const cache = getCache<T>(cacheKey);
  const unique = [...new Set(originalValues.map((v) => v.trim()).filter(Boolean))];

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
    state.completed.length, total,
    mapResultsToOriginal(originalValues, state.results), originalValues
  );

  let quotaExceeded = false;
  const isRateLimited = RATE_LIMITED_FUNCTIONS.has(edgeFunction);
  const batchSize = isRateLimited ? VT_BATCH_SIZE : state.pending.length;

  while (state.pending.length > 0) {
    if (signal.aborted) {
      clearState(storageKey);
      return;
    }

    const batch = state.pending.slice(0, batchSize);

    for (const item of batch) {
      if (signal.aborted) {
        clearState(storageKey);
        return;
      }

      try {
        const result = await singleLookup(edgeFunction, type, item, signal);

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
          state.completed.length, total,
          mapResultsToOriginal(originalValues, state.results), originalValues
        );
      } catch (e: any) {
        if (e.name === "AbortError" || signal.aborted) {
          clearState(storageKey);
          return;
        }
        throw e;
      }
    }

    if (quotaExceeded) break;

    if (state.pending.length > 0 && isRateLimited) {
      await new Promise((r) => {
        const t = setTimeout(r, VT_BATCH_DELAY_MS);
        signal.addEventListener("abort", () => { clearTimeout(t); r(undefined); }, { once: true });
      });
      if (signal.aborted) {
        clearState(storageKey);
        return;
      }
    }
  }

  clearState(storageKey);
  callbacks.onComplete(
    mapResultsToOriginal(originalValues, state.results), quotaExceeded, originalValues
  );
}
