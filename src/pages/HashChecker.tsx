import { useState, useCallback, useEffect } from "react";
import { HashInput } from "@/components/HashInput";
import { HashOptions } from "@/components/HashOptions";
import { HashResults } from "@/components/HashResults";
import { QuotaWarning } from "@/components/QuotaWarning";
import { ProgressBar } from "@/components/ProgressBar";
import { startLookup, stopLookup } from "@/lib/lookup-queue";
import { Checkbox } from "@/components/ui/checkbox";

export interface HashResult {
  input: string;
  md5: string | null;
  sha1: string | null;
  sha256: string | null;
  malicious: number | null;
  suspicious: number | null;
  total_engines: number | null;
  detection_ratio: string | null;
  error: string | null;
}

const STORAGE_KEY = "hashLookupProgress";

const HashChecker = () => {
  const [hashes, setHashes] = useState<string[]>([]);
  const [selectedColumns, setSelectedColumns] = useState<string[]>(["md5", "sha1", "sha256"]);
  const [results, setResults] = useState<HashResult[]>([]);
  const [loading, setLoading] = useState(false);
  const [quotaExceeded, setQuotaExceeded] = useState(false);
  const [progress, setProgress] = useState({ completed: 0, total: 0 });
  const [maliciousOnly, setMaliciousOnly] = useState(false);

  // Auto-resume on mount
  useEffect(() => {
    try {
      const saved = localStorage.getItem(STORAGE_KEY);
      if (saved) {
        const state = JSON.parse(saved);
        if (state.pending?.length > 0) {
          setLoading(true);
          const allValues = [...state.completed, ...state.pending];
          startLookup<HashResult>("hash", allValues, STORAGE_KEY, {
            onProgress: (completed, total, res) => {
              setProgress({ completed, total });
              setResults([...res]);
            },
            onComplete: (res, quota) => {
              setResults([...res]);
              setQuotaExceeded(quota);
              setLoading(false);
            },
            onError: (err) => {
              console.error(err);
              setLoading(false);
            },
          });
        }
      }
    } catch {}
  }, []);

  const handleLookup = useCallback(async () => {
    if (hashes.length === 0) return;
    setLoading(true);
    setResults([]);
    setQuotaExceeded(false);
    setProgress({ completed: 0, total: hashes.length });

    // Clear any old state
    localStorage.removeItem(STORAGE_KEY);

    startLookup<HashResult>("hash", hashes, STORAGE_KEY, {
      onProgress: (completed, total, res) => {
        setProgress({ completed, total });
        setResults([...res]);
      },
      onComplete: (res, quota) => {
        setResults([...res]);
        setQuotaExceeded(quota);
        setLoading(false);
      },
      onError: (err) => {
        console.error(err);
        setLoading(false);
      },
    });
  }, [hashes]);

  const handleStop = useCallback(() => {
    stopLookup();
    setLoading(false);
  }, []);

  const handleExportCSV = useCallback(() => {
    if (results.length === 0) return;

    let exportResults = results;
    if (maliciousOnly) {
      exportResults = results.filter((r) => (r.malicious ?? 0) + (r.suspicious ?? 0) > 0);
    }

    const headers = ["input_hash", ...selectedColumns, "detection_ratio", "error"];
    const rows = exportResults.map((r) =>
      headers.map((h) => {
        const key = h === "input_hash" ? "input" : h;
        const val = r[key as keyof HashResult];
        return val === null || val === undefined ? "" : String(val);
      })
    );

    const csv = [headers.join(","), ...rows.map((r) => r.map((v) => `"${v}"`).join(","))].join("\n");
    const blob = new Blob([csv], { type: "text/csv" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "hash_results.csv";
    a.click();
    URL.revokeObjectURL(url);
  }, [results, selectedColumns, maliciousOnly]);

  return (
    <div className="space-y-6">
      <HashInput onHashesChange={setHashes} />
      <HashOptions selected={selectedColumns} onChange={setSelectedColumns} />

      <div className="flex flex-wrap gap-3">
        <button
          onClick={loading ? handleStop : handleLookup}
          disabled={!loading && hashes.length === 0}
          className={`flex-1 py-3 rounded-md font-mono text-sm font-semibold transition-all ${
            loading
              ? "bg-destructive text-destructive-foreground hover:opacity-90"
              : "bg-primary text-primary-foreground hover:opacity-90 disabled:opacity-40 glow-primary"
          }`}
        >
          {loading
            ? `Stop (${progress.completed}/${progress.total})`
            : `Lookup ${hashes.length} hash${hashes.length !== 1 ? "es" : ""}`}
        </button>

        {results.length > 0 && (
          <div className="flex items-center gap-4">
            <div className="flex items-center gap-2">
              <Checkbox
                id="malicious-only"
                checked={maliciousOnly}
                onCheckedChange={(v) => setMaliciousOnly(v === true)}
              />
              <label htmlFor="malicious-only" className="text-xs font-mono text-muted-foreground cursor-pointer">
                Export malicious only
              </label>
            </div>
            <button
              onClick={handleExportCSV}
              className="px-6 py-3 rounded-md font-mono text-sm font-semibold bg-accent text-accent-foreground hover:opacity-90 transition-all"
            >
              Export CSV
            </button>
          </div>
        )}
      </div>

      {loading && <ProgressBar completed={progress.completed} total={progress.total} />}

      {quotaExceeded && <QuotaWarning />}

      {results.length > 0 && <HashResults results={results} columns={selectedColumns} />}
    </div>
  );
};

export default HashChecker;
