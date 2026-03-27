import { useState, useCallback, useEffect } from "react";
import { CommandBar } from "@/components/CommandBar";
import { ResultsTable, type ColumnDef } from "@/components/ResultsTable";
import { QuotaWarning } from "@/components/QuotaWarning";
import { ProgressBar } from "@/components/ProgressBar";
import { startLookup, stopLookup } from "@/lib/lookup-queue";
import { exportCSV } from "@/lib/csv-export";
import { getProvider } from "@/lib/providers";
import { Checkbox } from "@/components/ui/checkbox";
import { Download, Play, Square } from "lucide-react";

export interface HashResult {
  input: string;
  md5: string | null;
  sha1: string | null;
  sha256: string | null;
  file_name: string | null;
  malicious: number | null;
  suspicious: number | null;
  total_engines: number | null;
  detection_ratio: string | null;
  error: string | null;
}

const STORAGE_KEY = "hashLookupProgress";

const COLUMNS: ColumnDef[] = [
  { key: "input", label: "Input Hash" },
  { key: "md5", label: "MD5" },
  { key: "sha1", label: "SHA-1" },
  { key: "sha256", label: "SHA-256" },
  { key: "file_name", label: "File / Program", fallback: "Unknown" },
  {
    key: "detection_ratio",
    label: "Detection",
    render: (val, row) =>
      val ? (
        <span className={(row.malicious ?? 0) + (row.suspicious ?? 0) > 0 ? "text-destructive" : "text-accent"}>
          {val}
        </span>
      ) : (
        "—"
      ),
  },
];

const HashChecker = () => {
  const [allValues, setAllValues] = useState<string[]>([]);
  const [provider, setProvider] = useState("virustotal");
  const [results, setResults] = useState<HashResult[]>([]);
  const [loading, setLoading] = useState(false);
  const [quotaExceeded, setQuotaExceeded] = useState(false);
  const [progress, setProgress] = useState({ completed: 0, total: 0 });
  const [maliciousOnly, setMaliciousOnly] = useState(false);

  const uniqueCount = new Set(allValues.map((v) => v.trim()).filter(Boolean)).size;

  useEffect(() => {
    try {
      const saved = localStorage.getItem(STORAGE_KEY);
      if (saved) {
        const state = JSON.parse(saved);
        if (state.pending?.length > 0) {
          setLoading(true);
          const resumeValues = [...state.completed, ...state.pending];
          const prov = getProvider(provider);
          startLookup<HashResult>("hash", resumeValues, STORAGE_KEY, prov?.edgeFunction ?? "lookup-hashes", {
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

  const handleLookup = useCallback(() => {
    if (allValues.length === 0) return;
    setLoading(true);
    setResults([]);
    setQuotaExceeded(false);
    setProgress({ completed: 0, total: uniqueCount });
    localStorage.removeItem(STORAGE_KEY);

    const prov = getProvider(provider);
    startLookup<HashResult>("hash", allValues, STORAGE_KEY, prov?.edgeFunction ?? "lookup-hashes", {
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
  }, [allValues, uniqueCount, provider]);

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
    exportCSV(
      exportResults,
      [
        { key: "input", label: "Input Hash" },
        { key: "md5", label: "MD5" },
        { key: "sha1", label: "SHA-1" },
        { key: "sha256", label: "SHA-256" },
        { key: "file_name", label: "File / Program" },
        { key: "detection_ratio", label: "Detection Ratio" },
        { key: "error", label: "Error" },
      ],
      "hash_results.csv"
    );
  }, [results, maliciousOnly]);

  return (
    <div className="space-y-5">
      <CommandBar
        type="hash"
        placeholder={"Paste hashes — one per line, comma, or semicolon separated\ne4d909c290d0fb1ca068ffaddf22cbd0\n5d41402abc4b2a76b9719d911017c592"}
        provider={provider}
        onProviderChange={setProvider}
        onValuesChange={setAllValues}
      />

      <div className="flex flex-wrap gap-3">
        <button
          onClick={loading ? handleStop : handleLookup}
          disabled={!loading && allValues.length === 0}
          className={`flex-1 py-3 rounded-xl font-mono text-sm font-semibold transition-all inline-flex items-center justify-center gap-2 ${
            loading
              ? "glass !border-destructive/40 text-destructive hover:!bg-destructive/10"
              : "bg-primary text-primary-foreground hover:opacity-90 disabled:opacity-40 glow-primary"
          }`}
        >
          {loading ? (
            <>
              <Square className="w-3.5 h-3.5" />
              Stop ({progress.completed}/{progress.total})
            </>
          ) : (
            <>
              <Play className="w-3.5 h-3.5" />
              Lookup {allValues.length} hash{allValues.length !== 1 ? "es" : ""}
              {allValues.length !== uniqueCount ? ` (${uniqueCount} unique)` : ""}
            </>
          )}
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
                Malicious only
              </label>
            </div>
            <button
              onClick={handleExportCSV}
              className="px-5 py-3 rounded-xl font-mono text-sm font-semibold glass !border-accent/30 text-accent hover:!bg-accent/10 transition-all inline-flex items-center gap-2"
            >
              <Download className="w-3.5 h-3.5" />
              CSV
            </button>
          </div>
        )}
      </div>

      {loading && <ProgressBar completed={progress.completed} total={progress.total} totalIndicators={allValues.length} />}
      {quotaExceeded && <QuotaWarning />}
      {results.length > 0 && <ResultsTable results={results} columns={COLUMNS} />}
    </div>
  );
};

export default HashChecker;
