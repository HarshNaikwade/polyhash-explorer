import { callLookup } from "@/api/lookup-client";
import { readCache, writeCache } from "./cache";
import { clearQueue, loadQueue, saveQueue, type QueueState } from "./persistence";

const VT_BATCH_SIZE = 4;
const VT_BATCH_DELAY_MS = 60_000;
const ABUSEIPDB_CONCURRENCY = 8;

export interface LookupCallbacks<T> {
  onProgress: (completed: number, total: number, results: T[]) => void;
  onComplete: (results: T[], quotaExceeded: boolean) => void;
  onError: (msg: string) => void;
}

export interface StartOptions<T> {
  type: string;
  values: string[];
  storageKey: string;
  edgeFunction: string;
  providerId: string;
  rateLimited: boolean;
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
    const cache = readCache<T>(storageKey, edgeFunction);
    const unique = [...new Set(values.map((v) => v.trim()).filter(Boolean))];

    // Resume if pending state exists for the same provider; otherwise rebuild fresh state
    let state = loadQueue<T>(storageKey);
    const canResume = state && state.providerId === providerId && state.pending.length > 0;

    if (!canResume) {
      const completed: string[] = [];
      const pending: string[] = [];
      const results: Record<string, T> = {};
      for (const v of unique) {
        const cached = cache.get(v);
        if (cached) {
          completed.push(v);
          results[v] = { ...cached, _provider: providerId } as T;
        } else {
          pending.push(v);
        }
      }
      state = { completed, pending, results, providerId };
      saveQueue(storageKey, state);
    }

    const originalForOrder = canResume ? [...state!.completed, ...state!.pending] : unique;
    const total = state!.completed.length + state!.pending.length;
    callbacks.onProgress(state!.completed.length, total, this.orderedResults(state!, originalForOrder));

    let quotaExceeded = false;

    const handleResult = (item: string, result: any) => {
      const tagged = { ...result, _provider: providerId } as T;
      state!.completed.push(item);
      state!.results[item] = tagged;
      writeCache(storageKey, edgeFunction, item, result);
      saveQueue(storageKey, state!);
      callbacks.onProgress(state!.completed.length, total, this.orderedResults(state!, originalForOrder));
    };

    try {
      if (rateLimited) {
        // VirusTotal: batches of 4, 60s gap between batches
        while (state!.pending.length > 0 && !quotaExceeded) {
          if (signal.aborted) { clearQueue(storageKey); return; }

          const batch = state!.pending.splice(0, VT_BATCH_SIZE);

          for (const item of batch) {
            if (signal.aborted) { clearQueue(storageKey); return; }
            const result = await callLookup({ edgeFunction, type, value: item, signal });
            if (result.error === "QUOTA_EXCEEDED") {
              quotaExceeded = true;
              state!.pending.unshift(...batch.slice(batch.indexOf(item) + 1));
              break;
            }
            handleResult(item, result);
          }

          if (quotaExceeded || state!.pending.length === 0) break;
          await this.waitForRateWindow(signal);
        }
      } else {
        // AbuseIPDB & others: pool of N concurrent requests
        const queue = state!.pending.slice();
        state!.pending = queue; 

        const worker = async () => {
          while (true) {
            if (signal.aborted || quotaExceeded) return;
            const item = queue.shift();
            if (item === undefined) return;
            
            const idx = state!.pending.indexOf(item);
            if (idx >= 0) state!.pending.splice(idx, 1);

            const result = await callLookup({ edgeFunction, type, value: item, signal });
            if (signal.aborted) return;
            if (result.error === "QUOTA_EXCEEDED") {
              quotaExceeded = true;
              return;
            }
            handleResult(item, result);
          }
        };

        const workers = Array.from(
          { length: Math.min(ABUSEIPDB_CONCURRENCY, queue.length) },
          () => worker()
        );
        await Promise.all(workers);
      }
    } catch (e: any) {
      if (e?.name === "AbortError" || signal.aborted) {
        clearQueue(storageKey);
        return;
      }
      callbacks.onError(String(e?.message ?? e));
      return;
    }

    if (signal.aborted) { clearQueue(storageKey); return; }

    clearQueue(storageKey);
    callbacks.onComplete(this.orderedResults(state!, originalForOrder), quotaExceeded);
  }
}

const runner = new LookupRunner<any>();

export function startLookup<T extends { input: string; error?: string | null }>(
  opts: StartOptions<T>
) {
  return runner.start(opts as any);
}

export function stopLookup() {
  runner.stop();
}
