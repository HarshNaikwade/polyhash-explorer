import { useState, useCallback, useEffect } from "react";
import { CommandBar } from "@/components/CommandBar";
import { ResultsTable, type ColumnDef } from "@/components/ResultsTable";
import { QuotaWarning } from "@/components/QuotaWarning";
import { ProgressBar } from "@/components/ProgressBar";
import { startLookup, stopLookup } from "@/lib/lookup-queue";
import { exportCSV } from "@/lib/csv-export";
import { getProvider } from "@/lib/providers";
import { Download, Play, Square } from "lucide-react";

export interface IpResult {
  input: string;
  malicious: number | null;
  suspicious: number | null;
  total_engines: number | null;
  detection_ratio: string | null;
  country: string | null;
  as_owner: string | null;
  network: string | null;
  abuse_confidence_score: number | null;
  total_reports: number | null;
  isp: string | null;
  domain: string | null;
  last_reported_at: string | null;
  error: string | null;
}

const STORAGE_KEY = "ipLookupResults";

const VT_COLUMNS: ColumnDef[] = [
  { key: "input", label: "IP" },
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
  { key: "country", label: "Country" },
  { key: "as_owner", label: "Owner" },
  { key: "network", label: "Network" },
];

const ABUSEIPDB_COLUMNS: ColumnDef[] = [
  { key: "input", label: "IP" },
  {
    key: "abuse_confidence_score",
    label: "Abuse Score",
    render: (val) =>
      val !== null ? (
        <span className={val > 50 ? "text-destructive" : val > 0 ? "text-warning" : "text-accent"}>
          {val}%
        </span>
      ) : "—",
  },
  { key: "total_reports", label: "Reports" },
  { key: "country", label: "Country" },
  { key: "isp", label: "ISP" },
  { key: "domain", label: "Domain" },
  { key: "last_reported_at", label: "Last Reported" },
];

function getColumnsForProvider(providerId: string): ColumnDef[] {
  return providerId === "abuseipdb" ? ABUSEIPDB_COLUMNS : VT_COLUMNS;
}

function getCSVHeadersForProvider(providerId: string) {
  if (providerId === "abuseipdb") {
    return [
      { key: "input", label: "IP" },
      { key: "abuse_confidence_score", label: "Abuse Score" },
      { key: "total_reports", label: "Total Reports" },
      { key: "country", label: "Country" },
      { key: "isp", label: "ISP" },
      { key: "domain", label: "Domain" },
      { key: "last_reported_at", label: "Last Reported" },
      { key: "error", label: "Error" },
    ];
  }
  return [
    { key: "input", label: "IP" },
    { key: "malicious", label: "Malicious" },
    { key: "suspicious", label: "Suspicious" },
    { key: "detection_ratio", label: "Detection Ratio" },
    { key: "country", label: "Country" },
    { key: "as_owner", label: "Owner" },
    { key: "network", label: "Network" },
    { key: "error", label: "Error" },
  ];
}

const IpChecker = () => {
  const [allValues, setAllValues] = useState<string[]>([]);
  const [provider, setProvider] = useState("virustotal");
  const [results, setResults] = useState<IpResult[]>([]);
  const [loading, setLoading] = useState(false);
  const [quotaExceeded, setQuotaExceeded] = useState(false);
  const [progress, setProgress] = useState({ completed: 0, total: 0 });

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
          startLookup<IpResult>("ip", resumeValues, STORAGE_KEY, prov?.edgeFunction ?? "lookup-hashes", {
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
    startLookup<IpResult>("ip", allValues, STORAGE_KEY, prov?.edgeFunction ?? "lookup-hashes", {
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
    exportCSV(results, getCSVHeadersForProvider(provider), "ip_results.csv");
  }, [results, provider]);

  return (
    <div className="space-y-5">
      <CommandBar
        type="ip"
        placeholder={"Paste IPs — one per line\n8.8.8.8\n1.1.1.1\n185.220.101.1"}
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
              Check {allValues.length} IP{allValues.length !== 1 ? "s" : ""}
              {allValues.length !== uniqueCount ? ` (${uniqueCount} unique)` : ""}
            </>
          )}
        </button>

        {results.length > 0 && (
          <button
            onClick={handleExportCSV}
            className="px-5 py-3 rounded-xl font-mono text-sm font-semibold glass !border-accent/30 text-accent hover:!bg-accent/10 transition-all inline-flex items-center gap-2"
          >
            <Download className="w-3.5 h-3.5" />
            CSV
          </button>
        )}
      </div>

      {loading && <ProgressBar completed={progress.completed} total={progress.total} totalIndicators={allValues.length} />}
      {quotaExceeded && <QuotaWarning />}
      {results.length > 0 && <ResultsTable results={results} columns={getColumnsForProvider(provider)} />}
    </div>
  );
};

export default IpChecker;
