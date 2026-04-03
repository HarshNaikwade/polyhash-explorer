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
  /** Optional transform before CSV export (e.g. computed fields) */
  csvTransform?: (results: T[], provider: string) => Record<string, any>[];
  /** Optional filter before CSV export */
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
  const [results, setResults] = useState<T[]>([]);
  const [loading, setLoading] = useState(false);
  const [quotaExceeded, setQuotaExceeded] = useState(false);
  const [progress, setProgress] = useState({ completed: 0, total: 0 });
  const [filterActive, setFilterActive] = useState(false);
  const mountedRef = useRef(true);

  const uniqueCount = new Set(allValues.map((v) => v.trim()).filter(Boolean)).size;

  // Cleanup on unmount
  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  // Resume pending lookups from localStorage
  useEffect(() => {
    try {
      const saved = localStorage.getItem(storageKey);
      if (!saved) return;
      const state = JSON.parse(saved);
      if (!state.pending?.length) return;

      setLoading(true);
      const resumeValues = [...state.completed, ...state.pending];
      const prov = getProvider(provider);
      startLookup<T>(type, resumeValues, storageKey, prov?.edgeFunction ?? "lookup-hashes", {
        onProgress: (completed, total, res) => {
          if (!mountedRef.current) return;
          setProgress({ completed, total });
          setResults([...res]);
        },
        onComplete: (res, quota) => {
          if (!mountedRef.current) return;
          setResults([...res]);
          setQuotaExceeded(quota);
          setLoading(false);
        },
        onError: () => {
          if (!mountedRef.current) return;
          setLoading(false);
        },
      });
    } catch {
      // Corrupted state - ignore
    }
  }, []);

  const handleLookup = useCallback(() => {
    if (allValues.length === 0) return;
    setLoading(true);
    setResults([]);
    setQuotaExceeded(false);
    setProgress({ completed: 0, total: uniqueCount });
    localStorage.removeItem(storageKey);

    const prov = getProvider(provider);
    startLookup<T>(type, allValues, storageKey, prov?.edgeFunction ?? "lookup-hashes", {
      onProgress: (completed, total, res) => {
        if (!mountedRef.current) return;
        setProgress({ completed, total });
        setResults([...res]);
      },
      onComplete: (res, quota) => {
        if (!mountedRef.current) return;
        setResults([...res]);
        setQuotaExceeded(quota);
        setLoading(false);
      },
      onError: () => {
        if (!mountedRef.current) return;
        setLoading(false);
      },
    });
  }, [allValues, uniqueCount, provider, type, storageKey]);

  const handleStop = useCallback(() => {
    stopLookup();
    setLoading(false);
    localStorage.removeItem(storageKey);
  }, [storageKey]);

  const handleExportCSV = useCallback(() => {
    if (results.length === 0) return;
    let exportData: Record<string, any>[] = results;

    if (csvFilter) {
      exportData = csvFilter(results, filterActive);
    }
    if (csvTransform) {
      exportData = csvTransform(exportData as T[], provider);
    }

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
