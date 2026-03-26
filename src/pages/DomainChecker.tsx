import { useState, useCallback } from "react";
import { LookupInput } from "@/components/LookupInput";
import { ResultsTable, type ColumnDef } from "@/components/ResultsTable";
import { ProviderSelector } from "@/components/ProviderSelector";
import { QuotaWarning } from "@/components/QuotaWarning";
import { ProgressBar } from "@/components/ProgressBar";
import { startLookup, stopLookup } from "@/lib/lookup-queue";
import { exportCSV } from "@/lib/csv-export";
import { getProvider } from "@/lib/providers";

export interface DomainResult {
  input: string;
  malicious: number | null;
  suspicious: number | null;
  total_engines: number | null;
  detection_ratio: string | null;
  categories: string | null;
  reputation: number | null;
  error: string | null;
}

const STORAGE_KEY = "domainLookupResults";

const COLUMNS: ColumnDef[] = [
  { key: "input", label: "Domain" },
  { key: "malicious", label: "Malicious" },
  { key: "suspicious", label: "Suspicious" },
  {
    key: "detection_ratio",
    label: "Detection",
    render: (val, row) =>
      val ? (
        <span className={(row.malicious ?? 0) + (row.suspicious ?? 0) > 0 ? "text-destructive" : "text-accent"}>
          {val}
        </span>
      ) : "—",
  },
  { key: "categories", label: "Categories" },
  { key: "reputation", label: "Reputation" },
];

const DomainChecker = () => {
  const [allValues, setAllValues] = useState<string[]>([]);
  const [provider, setProvider] = useState("virustotal");
  const [results, setResults] = useState<DomainResult[]>([]);
  const [loading, setLoading] = useState(false);
  const [quotaExceeded, setQuotaExceeded] = useState(false);
  const [progress, setProgress] = useState({ completed: 0, total: 0 });

  const uniqueCount = new Set(allValues.map((v) => v.trim()).filter(Boolean)).size;

  const handleLookup = useCallback(() => {
    if (allValues.length === 0) return;
    setLoading(true);
    setResults([]);
    setQuotaExceeded(false);
    setProgress({ completed: 0, total: uniqueCount });
    localStorage.removeItem(STORAGE_KEY);

    const prov = getProvider(provider);
    startLookup<DomainResult>("domain", allValues, STORAGE_KEY, prov?.edgeFunction ?? "lookup-hashes", {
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
    exportCSV(
      results,
      [
        { key: "input", label: "Domain" },
        { key: "malicious", label: "Malicious" },
        { key: "suspicious", label: "Suspicious" },
        { key: "detection_ratio", label: "Detection Ratio" },
        { key: "categories", label: "Categories" },
        { key: "reputation", label: "Reputation" },
        { key: "error", label: "Error" },
      ],
      "domain_results.csv"
    );
  }, [results]);

  return (
    <div className="space-y-6">
      <div className="flex items-center gap-4">
        <ProviderSelector type="domain" selected={provider} onChange={setProvider} />
      </div>

      <LookupInput
        label="Paste domains (one per line)"
        placeholder={"example.com\nmalicious-domain.xyz"}
        onValuesChange={setAllValues}
      />

      <div className="flex flex-wrap gap-3">
        <button
          onClick={loading ? handleStop : handleLookup}
          disabled={!loading && allValues.length === 0}
          className={`flex-1 py-3 rounded-md font-mono text-sm font-semibold transition-all ${
            loading
              ? "bg-destructive text-destructive-foreground hover:opacity-90"
              : "bg-primary text-primary-foreground hover:opacity-90 disabled:opacity-40 glow-primary"
          }`}
        >
          {loading
            ? `Stop (${progress.completed}/${progress.total})`
            : `Check ${allValues.length} domain${allValues.length !== 1 ? "s" : ""}${allValues.length !== uniqueCount ? ` (${uniqueCount} unique)` : ""}`}
        </button>

        {results.length > 0 && (
          <button
            onClick={handleExportCSV}
            className="px-6 py-3 rounded-md font-mono text-sm font-semibold bg-accent text-accent-foreground hover:opacity-90 transition-all"
          >
            Export CSV
          </button>
        )}
      </div>

      {loading && <ProgressBar completed={progress.completed} total={progress.total} totalIndicators={allValues.length} />}
      {quotaExceeded && <QuotaWarning />}
      {results.length > 0 && <ResultsTable results={results} columns={COLUMNS} />}
    </div>
  );
};

export default DomainChecker;
