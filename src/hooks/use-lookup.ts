import { useState, useCallback, useEffect, useRef } from "react";
import { startLookup, stopLookup } from "@/lib/lookup-queue";
import { exportCSV } from "@/lib/csv-export";
import { getProvider } from "@/lib/providers";
import type { LookupType } from "@/lib/providers";

interface UseLookupOptions<T> {
  type: LookupType;
  storageKey: string;
  defaultProvider: string;
  csvHeaders: { key: string; label: string }[];
  csvFilename: string;
  csvTransform?: (results: T[], provider: string) => Record<string, any>[];
  csvFilter?: (results: T[], filterState: boolean) => T[];
}

export function useLookup<T extends { input: string; error: string | null }>({
  type,
  storageKey,
  defaultProvider,
  csvHeaders,
  csvFilename,
  csvTransform,
  csvFilter,
}: UseLookupOptions<T>) {
  const [allValues, setAllValues] = useState<string[]>([]);
  const [provider, setProvider] = useState(defaultProvider);
  // Authoritative store: input -> result (persists across provider switches & re-runs)
  const [resultsMap, setResultsMap] = useState<Record<string, T>>({});
  const [loading, setLoading] = useState(false);
  const [quotaExceeded, setQuotaExceeded] = useState(false);
  const [progress, setProgress] = useState({ completed: 0, total: 0 });
  const [filterActive, setFilterActive] = useState(false);
  const mountedRef = useRef(true);

  const uniqueCount = new Set(allValues.map((v) => v.trim()).filter(Boolean)).size;

  // Derived ordered results aligned to current input list (only entries we have results for)
  const results: T[] = (() => {
    const seen = new Set<string>();
    const ordered: T[] = [];
    for (const v of allValues) {
      const key = v.trim();
      if (!key || seen.has(key)) continue;
      seen.add(key);
      if (resultsMap[key]) ordered.push(resultsMap[key]);
    }
    // Include any extra results not in current input (e.g., resumed)
    for (const [k, r] of Object.entries(resultsMap)) {
      if (!seen.has(k)) ordered.push(r);
    }
    return ordered;
  })();

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const mergeResults = useCallback((incoming: T[], providerId: string) => {
    setResultsMap((prev) => {
      const next = { ...prev };
      for (const r of incoming) {
        if (!r || !r.input) continue;
        const tagged = { ...r, _provider: providerId } as T;
        const existing = next[r.input];
        if (!existing) {
          next[r.input] = tagged;
        } else if (existing.error && !r.error) {
          next[r.input] = tagged;
        }
      }
      return next;
    });
  }, []);

  const runLookup = useCallback(
    (valuesToProcess: string[], totalForProgress: number, alreadyComplete: number) => {
      const prov = getProvider(provider);
      startLookup<T>(type, valuesToProcess, storageKey, prov?.edgeFunction ?? "lookup-hashes", {
        onProgress: (completed, _total, res) => {
          if (!mountedRef.current) return;
          setProgress({ completed: completed + alreadyComplete, total: totalForProgress });
          mergeResults(res, provider);
        },
        onComplete: (res, quota) => {
          if (!mountedRef.current) return;
          mergeResults(res, provider);
          setQuotaExceeded(quota);
          setLoading(false);
        },
        onError: () => {
          if (!mountedRef.current) return;
          setLoading(false);
        },
      });
    },
    [provider, type, storageKey, mergeResults]
  );

  // Resume pending lookups from localStorage on mount
  useEffect(() => {
    try {
      const saved = localStorage.getItem(storageKey);
      if (!saved) return;
      const state = JSON.parse(saved);
      if (!state.pending?.length) return;

      // Seed map with previously completed results
      if (state.results) {
        setResultsMap((prev) => ({ ...state.results, ...prev }));
      }
      const total = (state.completed?.length ?? 0) + state.pending.length;
      setLoading(true);
      setProgress({ completed: state.completed?.length ?? 0, total });
      runLookup(state.pending, total, state.completed?.length ?? 0);
    } catch {
      // ignore
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const handleLookup = useCallback(() => {
    if (allValues.length === 0) return;
    const unique = Array.from(new Set(allValues.map((v) => v.trim()).filter(Boolean)));
    // Skip already validated (no error)
    const remaining = unique.filter((v) => !resultsMap[v] || resultsMap[v].error);
    if (remaining.length === 0) return;

    setLoading(true);
    setQuotaExceeded(false);
    const alreadyDone = unique.length - remaining.length;
    setProgress({ completed: alreadyDone, total: unique.length });
    // Clear any stale resume state for new run
    localStorage.removeItem(storageKey);

    runLookup(remaining, unique.length, alreadyDone);
  }, [allValues, resultsMap, storageKey, runLookup]);

  const handleStop = useCallback(() => {
    stopLookup();
    setLoading(false);
    localStorage.removeItem(storageKey);
  }, [storageKey]);

  const handleExportCSV = useCallback(() => {
    if (results.length === 0) return;
    let exportData: Record<string, any>[] = results;
    if (csvFilter) exportData = csvFilter(results, filterActive);
    if (csvTransform) exportData = csvTransform(exportData as T[], provider);
    exportCSV(exportData, csvHeaders, csvFilename);
  }, [results, filterActive, provider, csvHeaders, csvFilename, csvFilter, csvTransform]);

  return {
    allValues,
    setAllValues,
    provider,
    setProvider,
    results,
    loading,
    quotaExceeded,
    progress,
    uniqueCount,
    filterActive,
    setFilterActive,
    handleLookup,
    handleStop,
    handleExportCSV,
  };
}
