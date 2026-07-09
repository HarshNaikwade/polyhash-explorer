import { useState, useCallback, useEffect, useMemo, useRef } from "react";
import { toast } from "sonner";
import { startLookup, stopLookup } from "@/lookup/queue";
import { MAX_RETRIES } from "@/api/lookup-client";
import { exportCSV } from "@/export/csv";
import { getProvider, type LookupType } from "@/api/providers";
import { getByokKey } from "@/lib/byok";

const TYPE_LABELS: Record<LookupType, string> = {
  hash: "hash",
  ip: "IP",
  url: "URL",
  domain: "domain",
};

interface UseLookupOptions<T> {
  type: LookupType;
  storageKey: string;
  defaultProvider: string;
  csvHeaders: { key: string; label: string }[];
  csvFilename: string;
  csvTransform?: (results: T[], provider: string) => Record<string, unknown>[];
  csvFilter?: (results: T[], filterState: boolean) => T[];
  /** Extra request-body fields sent with every lookup (e.g. allowSubmit). */
  requestExtras?: Record<string, unknown>;
  /** Returns an immediate local result for values that shouldn't hit the API (e.g. private IPs). */
  preFilter?: (value: string) => T | null;
}

export function useLookup<T extends { input: string; error: string | null; _provider?: string }>({
  type,
  storageKey,
  defaultProvider,
  csvHeaders,
  csvFilename,
  csvTransform,
  csvFilter,
  requestExtras,
  preFilter,
}: UseLookupOptions<T>) {
  const [allValues, setAllValues] = useState<string[]>([]);
  const [provider, setProvider] = useState(defaultProvider);
  const [resultsMap, setResultsMap] = useState<Record<string, T>>({});
  const [loading, setLoading] = useState(false);
  const [quotaExceeded, setQuotaExceeded] = useState(false);
  const [progress, setProgress] = useState({ completed: 0, total: 0 });
  const [filterActive, setFilterActive] = useState(false);
  const mountedRef = useRef(true);

  const uniqueCount = useMemo(
    () => new Set(allValues.map((v) => v.trim()).filter(Boolean)).size,
    [allValues]
  );

  // Memoized derived ordered results
  const results: T[] = useMemo(() => {
    const seen = new Set<string>();
    const ordered: T[] = [];
    for (const v of allValues) {
      const key = v.trim();
      if (!key || seen.has(key)) continue;
      seen.add(key);
      const r = resultsMap[key];
      if (r) ordered.push(r);
    }
    for (const [k, r] of Object.entries(resultsMap)) {
      if (!seen.has(k)) ordered.push(r);
    }
    return ordered;
  }, [allValues, resultsMap]);

  useEffect(() => {
    mountedRef.current = true;
    return () => { mountedRef.current = false; };
  }, []);

  const mergeResults = useCallback((incoming: T[]) => {
    setResultsMap((prev) => {
      const next = { ...prev };
      for (const r of incoming) {
        if (!r || !r.input) continue;
        const existing = next[r.input];
        // A result from a different provider always wins (the user explicitly
        // switched); within the same provider, never let an errored retry
        // clobber an earlier success.
        const providerChanged =
          existing && r._provider && existing._provider !== r._provider;
        if (!existing || providerChanged || (existing.error && !r.error)) {
          next[r.input] = r;
        }
      }
      return next;
    });
  }, []);

  const runLookup = useCallback(
    (
      valuesToProcess: string[],
      totalForProgress: number,
      alreadyComplete: number,
      providerId: string,
      extras?: Record<string, unknown>
    ) => {
      const prov = getProvider(providerId);
      if (!prov) {
        setLoading(false);
        return;
      }
      // BYOK: the user's own key (if saved for this provider) rides along with
      // every request. Drop any stale key from persisted extras first, so a
      // removed key can never be resurrected by a resumed run.
      const { userApiKey: _stale, ...cleanExtras } = (extras ?? {}) as Record<string, unknown>;
      const byokKey = prov.requiresKey ? getByokKey(providerId) : null;
      const mergedExtras = {
        ...cleanExtras,
        ...(byokKey ? { userApiKey: byokKey } : {}),
      };
      startLookup<T>({
        type,
        values: valuesToProcess,
        storageKey,
        edgeFunction: prov.edgeFunction,
        providerId,
        rateLimited: prov.rateLimited,
        extras: mergedExtras,
        preFilter,
        callbacks: {
          onProgress: (completed, _total, res) => {
            if (!mountedRef.current) return;
            setProgress({ completed: completed + alreadyComplete, total: totalForProgress });
            mergeResults(res);
          },
          onComplete: (res, quota, failedCount) => {
            if (!mountedRef.current) return;
            mergeResults(res);
            setQuotaExceeded(quota);
            setLoading(false);
            if (failedCount > 0) {
              toast.error(
                `${failedCount} ${TYPE_LABELS[type]} lookup${failedCount === 1 ? "" : "s"} failed after ${MAX_RETRIES} retries`,
                {
                  description: "Failed rows are marked in the results. Press Check again to retry only the failed ones.",
                  duration: 10_000,
                }
              );
            }
          },
          onError: (msg) => {
            if (!mountedRef.current) return;
            setLoading(false);
            toast.error(`Lookup failed: ${msg}`);
          },
        },
      });
    },
    [type, storageKey, mergeResults, preFilter]
  );

  // Resume on mount (uses persisted providerId, not the current default)
  useEffect(() => {
    try {
      const saved = localStorage.getItem(storageKey);
      if (!saved) return;
      const state = JSON.parse(saved);
      if (!state.pending?.length) return;

      if (state.results) {
        setResultsMap((prev) => ({ ...state.results, ...prev }));
      }
      const total = (state.completed?.length ?? 0) + state.pending.length;
      const resumeProvider: string = state.providerId ?? defaultProvider;
      setProvider(resumeProvider);
      setLoading(true);
      setProgress({ completed: state.completed?.length ?? 0, total });
      runLookup(state.pending, total, state.completed?.length ?? 0, resumeProvider, state.extras);
    } catch { /* ignore */ }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const handleLookup = useCallback(() => {
    if (allValues.length === 0) return;
    const unique = Array.from(new Set(allValues.map((v) => v.trim()).filter(Boolean)));
    // Re-check a value when it has no result, an errored result, or a result
    // from a different provider (switching providers re-runs the batch).
    const remaining = unique.filter((v) => {
      const existing = resultsMap[v];
      return !existing || existing.error || existing._provider !== provider;
    });
    if (remaining.length === 0) return;

    setLoading(true);
    setQuotaExceeded(false);
    const alreadyDone = unique.length - remaining.length;
    setProgress({ completed: alreadyDone, total: unique.length });
    localStorage.removeItem(storageKey);

    runLookup(remaining, unique.length, alreadyDone, provider, requestExtras);
  }, [allValues, resultsMap, storageKey, runLookup, provider, requestExtras]);

  const handleStop = useCallback(() => {
    stopLookup(storageKey);
    setLoading(false);
    localStorage.removeItem(storageKey);
  }, [storageKey]);

  const handleExportCSV = useCallback(() => {
    if (results.length === 0) return;
    let exportData: T[] | Record<string, unknown>[] = results;
    if (csvFilter) exportData = csvFilter(results, filterActive);
    if (csvTransform) exportData = csvTransform(exportData as T[], provider);
    exportCSV(exportData, csvHeaders, csvFilename);
  }, [results, filterActive, provider, csvHeaders, csvFilename, csvFilter, csvTransform]);

  return {
    allValues, setAllValues,
    provider, setProvider,
    results, loading, quotaExceeded, progress, uniqueCount,
    filterActive, setFilterActive,
    handleLookup, handleStop, handleExportCSV,
  };
}
