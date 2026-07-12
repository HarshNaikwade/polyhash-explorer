import { callLookup, type LookupResult } from "@/api/lookup-client";
import { ResultCache } from "./cache";
import { clearQueue, loadQueue, saveQueue, type QueueState } from "./persistence";

const VT_BATCH_SIZE = 4;
const VT_BATCH_DELAY_MS = 60_000;
const ABUSEIPDB_CONCURRENCY = 8;
/** Consecutive per-minute rate-limit backoffs before giving up on the run. */
const MAX_RATE_LIMIT_WAITS = 3;

/** Sentinel errors handled by dedicated quota UI, not counted as lookup failures. */
const SENTINEL_ERRORS = new Set(["QUOTA_EXCEEDED", "RATE_LIMITED"]);

/**
 * BYOK keys ride along with each request but must never reach localStorage:
 * persisting them would leak the key into queue state and keep a removed key
 * alive across resumes.
 */
function stripSecrets(
  extras?: Record<string, unknown>
): Record<string, unknown> | undefined {
  if (!extras || !("userApiKey" in extras)) return extras;
  const { userApiKey: _secret, ...rest } = extras;
  return rest;
}

export interface LookupCallbacks<T> {
  onProgress: (completed: number, total: number, results: T[]) => void;
  onComplete: (results: T[], quotaExceeded: boolean, failedCount: number) => void;
  onError: (msg: string) => void;
}

export interface StartOptions<T> {
  type: string;
  values: string[];
  storageKey: string;
  edgeFunction: string;
  providerId: string;
  rateLimited: boolean;
  /** Extra request-body fields forwarded to the edge function (e.g. allowSubmit). */
  extras?: Record<string, unknown>;
  /** Returns an immediate local result for values that shouldn't hit the API (e.g. private IPs). */
  preFilter?: (value: string) => T | null;
  callbacks: LookupCallbacks<T>;
}

export class LookupRunner<T extends { input: string; error?: string | null }> {
  private controller: AbortController | null = null;

  stop() {
    if (this.controller) {
      this.controller.abort();
      this.controller = null;
    }
  }

  private orderedResults(state: QueueState<T>, originalValues: string[]): T[] {
    const seen = new Set<string>();
    const out: T[] = [];
    for (const v of originalValues) {
      if (seen.has(v)) continue;
      seen.add(v);
      const r = state.results[v];
      if (r) out.push(r);
    }
    return out;
  }

  private async waitForRateWindow(signal: AbortSignal): Promise<void> {
    return new Promise((resolve) => {
      const t = setTimeout(resolve, VT_BATCH_DELAY_MS);
      signal.addEventListener("abort", () => { clearTimeout(t); resolve(); }, { once: true });
    });
  }

  async start(opts: StartOptions<T>): Promise<void> {
    this.stop();
    this.controller = new AbortController();
    const signal = this.controller.signal;

    const { type, values, storageKey, edgeFunction, providerId, rateLimited, callbacks } = opts;
    const cache = new ResultCache<T>(storageKey, edgeFunction);
    const unique = [...new Set(values.map((v) => v.trim()).filter(Boolean))];

    // Resume if pending state exists for the same provider; otherwise rebuild fresh state
    let state = loadQueue<T>(storageKey);
    const canResume = state && state.providerId === providerId && state.pending.length > 0;

    // Scrub secrets that older versions persisted into queue state
    if (state?.extras) state.extras = stripSecrets(state.extras);

    if (!canResume) {
      const completed: string[] = [];
      const pending: string[] = [];
      const results: Record<string, T> = {};
      for (const v of unique) {
        const pre = opts.preFilter?.(v);
        if (pre) {
          completed.push(v);
          results[v] = { ...pre, _provider: providerId } as T;
          continue;
        }
        const cached = cache.get(v);
        if (cached) {
          completed.push(v);
          results[v] = { ...cached, _provider: providerId } as T;
        } else {
          pending.push(v);
        }
      }
      state = { completed, pending, results, providerId, extras: stripSecrets(opts.extras) };
      saveQueue(storageKey, state);
    }

    // Requests always use the caller's live extras (which carry the current
    // BYOK key); persisted state.extras is the sanitized fallback.
    const extras = opts.extras ?? state!.extras;
    const originalForOrder = canResume ? [...state!.completed, ...state!.pending] : unique;
    const total = state!.completed.length + state!.pending.length;
    callbacks.onProgress(state!.completed.length, total, this.orderedResults(state!, originalForOrder));

    let quotaExceeded = false;
    let failedCount = 0;

    // Items stay in `pending` until they succeed, so an interrupted run
    // (tab close, quota wall) resumes without losing in-flight indicators.
    const handleResult = (item: string, result: LookupResult) => {
      if (result?.error && !SENTINEL_ERRORS.has(result.error)) failedCount++;
      const idx = state!.pending.indexOf(item);
      if (idx >= 0) state!.pending.splice(idx, 1);
      const tagged = { ...result, _provider: providerId } as unknown as T;
      state!.completed.push(item);
      state!.results[item] = tagged;
      cache.set(item, result as unknown as LookupResult);
      saveQueue(storageKey, state!);
      callbacks.onProgress(state!.completed.length, total, this.orderedResults(state!, originalForOrder));
    };

    try {
      if (rateLimited) {
        // VirusTotal: batches of 4, 60s gap between batches
        let rateLimitWaits = 0;

        while (state!.pending.length > 0 && !quotaExceeded) {
          if (signal.aborted) { clearQueue(storageKey); return; }

          const batch = state!.pending.slice(0, VT_BATCH_SIZE);

          for (const item of batch) {
            if (signal.aborted) { clearQueue(storageKey); return; }
            const result = await callLookup({ edgeFunction, type, value: item, signal, extras });
            if (result.error === "QUOTA_EXCEEDED") {
              quotaExceeded = true;
              break;
            }
            if (result.error === "RATE_LIMITED") {
              // Per-minute limit hit (e.g. another user is running lookups):
              // leave the item pending, wait a window, and try again.
              rateLimitWaits++;
              if (rateLimitWaits >= MAX_RATE_LIMIT_WAITS) quotaExceeded = true;
              break;
            }
            rateLimitWaits = 0;
            handleResult(item, result);
          }

          if (quotaExceeded || state!.pending.length === 0) break;
          await this.waitForRateWindow(signal);
        }
      } else {
        // AbuseIPDB & others: pool of N concurrent requests
        const queue = [...state!.pending];

        // Per-minute rate-limit backoff shared across workers: the first
        // worker to hit it opens one wait window that the others join.
        let rateLimitWaits = 0;
        let backoffPromise: Promise<void> | null = null;

        const worker = async () => {
          while (true) {
            if (signal.aborted || quotaExceeded) return;
            const item = queue.shift();
            if (item === undefined) return;

            const result = await callLookup({ edgeFunction, type, value: item, signal, extras });
            if (signal.aborted) return;
            if (result.error === "QUOTA_EXCEEDED") {
              quotaExceeded = true;
              return;
            }
            if (result.error === "RATE_LIMITED") {
              // Transient per-minute limit: leave the item queued, back off, retry
              queue.push(item);
              if (!backoffPromise) {
                rateLimitWaits++;
                if (rateLimitWaits >= MAX_RATE_LIMIT_WAITS) {
                  quotaExceeded = true;
                  return;
                }
                const wait = this.waitForRateWindow(signal).then(() => {
                  if (backoffPromise === wait) backoffPromise = null;
                });
                backoffPromise = wait;
              }
              await backoffPromise;
              continue;
            }
            rateLimitWaits = 0;
            handleResult(item, result);
          }
        };

        const workers = Array.from(
          { length: Math.min(ABUSEIPDB_CONCURRENCY, queue.length) },
          () => worker()
        );
        await Promise.all(workers);
      }
    } catch (e) {
      const err = e as { name?: string; message?: string };
      if (err?.name === "AbortError" || signal.aborted) {
        clearQueue(storageKey);
        return;
      }
      callbacks.onError(String(err?.message ?? e));
      return;
    }

    if (signal.aborted) { clearQueue(storageKey); return; }

    // Keep the queue when the quota wall was hit so tomorrow's visit resumes it.
    if (!quotaExceeded) clearQueue(storageKey);
    callbacks.onComplete(this.orderedResults(state!, originalForOrder), quotaExceeded, failedCount);
  }
}

// One runner per storage key: pages run independently (a hash run no longer
// aborts an IP run), while restarting the same page replaces its own run.
type BaseResult = { input: string; error?: string | null };
const runners = new Map<string, LookupRunner<BaseResult>>();

export function startLookup<T extends BaseResult>(opts: StartOptions<T>) {
  let runner = runners.get(opts.storageKey);
  if (!runner) {
    runner = new LookupRunner<BaseResult>();
    runners.set(opts.storageKey, runner);
  }
  // Safe: each runner only ever receives options for its own page's row type
  return runner.start(opts as unknown as StartOptions<BaseResult>);
}

export function stopLookup(storageKey: string) {
  runners.get(storageKey)?.stop();
}
