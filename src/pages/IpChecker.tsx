import { useState, useCallback, useEffect } from "react";
import { QuotaWarning } from "@/components/QuotaWarning";
import { ProgressBar } from "@/components/ProgressBar";
import { startLookup, stopLookup } from "@/lib/lookup-queue";
import { Upload, AlertTriangle } from "lucide-react";

export interface IpResult {
  input: string;
  malicious: number | null;
  suspicious: number | null;
  total_engines: number | null;
  detection_ratio: string | null;
  country: string | null;
  as_owner: string | null;
  network: string | null;
  error: string | null;
}

const STORAGE_KEY = "ipLookupResults";

function friendlyError(err: string): string {
  if (err === "QUOTA_EXCEEDED") return "Quota exceeded";
  if (err.includes("Not a valid")) return err;
  if (err.includes("not found")) return err;
  if (err.includes("API error")) return err;
  if (err.includes("Failed to fetch") || err.includes("NetworkError")) return "Network error";
  if (err.includes("timed out") || err.includes("timeout")) return "Request timed out";
  return "Lookup failed";
}

const IpChecker = () => {
  const [text, setText] = useState("");
  const [ips, setIps] = useState<string[]>([]);
  const [results, setResults] = useState<IpResult[]>([]);
  const [loading, setLoading] = useState(false);
  const [quotaExceeded, setQuotaExceeded] = useState(false);
  const [progress, setProgress] = useState({ completed: 0, total: 0 });

  const parseIps = useCallback((value: string) => {
    setText(value);
    const lines = value
      .split(/[\n,;]+/)
      .map((l) => l.trim())
      .filter((l) => l.length > 0);
    setIps(lines);
  }, []);

  const handleFile = useCallback(
    (e: React.ChangeEvent<HTMLInputElement>) => {
      const file = e.target.files?.[0];
      if (!file) return;
      const reader = new FileReader();
      reader.onload = () => {
        if (typeof reader.result === "string") parseIps(reader.result);
      };
      reader.readAsText(file);
    },
    [parseIps]
  );

  // Auto-resume
  useEffect(() => {
    try {
      const saved = localStorage.getItem(STORAGE_KEY);
      if (saved) {
        const state = JSON.parse(saved);
        if (state.pending?.length > 0) {
          setLoading(true);
          const allValues = [...state.completed, ...state.pending];
          startLookup<IpResult>("ip", allValues, STORAGE_KEY, {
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
    if (ips.length === 0) return;
    setLoading(true);
    setResults([]);
    setQuotaExceeded(false);
    setProgress({ completed: 0, total: ips.length });
    localStorage.removeItem(STORAGE_KEY);

    startLookup<IpResult>("ip", ips, STORAGE_KEY, {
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
  }, [ips]);

  const handleStop = useCallback(() => {
    stopLookup();
    setLoading(false);
  }, []);

  const handleExportCSV = useCallback(() => {
    if (results.length === 0) return;
    const headers = ["ip", "malicious", "suspicious", "detection_ratio", "country", "as_owner", "network", "error"];
    const rows = results.map((r) =>
      headers.map((h) => {
        const key = h === "ip" ? "input" : h;
        const val = r[key as keyof IpResult];
        return val === null || val === undefined ? "" : String(val);
      })
    );
    const csv = [headers.join(","), ...rows.map((r) => r.map((v) => `"${v}"`).join(","))].join("\n");
    const blob = new Blob([csv], { type: "text/csv" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "ip_results.csv";
    a.click();
    URL.revokeObjectURL(url);
  }, [results]);

  return (
    <div className="space-y-6">
      {/* Input */}
      <div className="space-y-2">
        <label className="text-sm font-mono text-muted-foreground">
          Paste IPs (one per line, comma, or semicolon separated)
        </label>
        <textarea
          value={text}
          onChange={(e) => parseIps(e.target.value)}
          placeholder={"8.8.8.8\n1.1.1.1\n185.220.101.1"}
          className="w-full h-40 bg-muted border border-border rounded-md p-3 font-mono text-sm text-foreground placeholder:text-muted-foreground/40 focus:outline-none focus:ring-1 focus:ring-primary resize-none"
        />
        <label className="inline-flex items-center gap-2 px-4 py-2 rounded-md bg-secondary text-secondary-foreground font-mono text-xs cursor-pointer hover:opacity-80 transition-opacity">
          <Upload className="w-3.5 h-3.5" />
          Upload file
          <input type="file" accept=".txt,.csv" onChange={handleFile} className="hidden" />
        </label>
      </div>

      {/* Actions */}
      <div className="flex flex-wrap gap-3">
        <button
          onClick={loading ? handleStop : handleLookup}
          disabled={!loading && ips.length === 0}
          className={`flex-1 py-3 rounded-md font-mono text-sm font-semibold transition-all ${
            loading
              ? "bg-destructive text-destructive-foreground hover:opacity-90"
              : "bg-primary text-primary-foreground hover:opacity-90 disabled:opacity-40 glow-primary"
          }`}
        >
          {loading
            ? `Stop (${progress.completed}/${progress.total})`
            : `Check ${ips.length} IP${ips.length !== 1 ? "s" : ""}`}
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

      {loading && <ProgressBar completed={progress.completed} total={progress.total} />}
      {quotaExceeded && <QuotaWarning />}

      {/* Results table */}
      {results.length > 0 && (
        <div className="border border-border rounded-md overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-xs font-mono">
              <thead>
                <tr className="bg-muted">
                  <th className="text-left px-3 py-2 text-muted-foreground font-semibold">IP</th>
                  <th className="text-left px-3 py-2 text-muted-foreground font-semibold">Malicious</th>
                  <th className="text-left px-3 py-2 text-muted-foreground font-semibold">Suspicious</th>
                  <th className="text-left px-3 py-2 text-muted-foreground font-semibold">Detection</th>
                  <th className="text-left px-3 py-2 text-muted-foreground font-semibold">Country</th>
                  <th className="text-left px-3 py-2 text-muted-foreground font-semibold">Owner</th>
                  <th className="text-left px-3 py-2 text-muted-foreground font-semibold">Network</th>
                  <th className="text-left px-3 py-2 text-muted-foreground font-semibold">Status</th>
                </tr>
              </thead>
              <tbody>
                {results.map((r, i) => (
                  <tr key={i} className="border-t border-border hover:bg-muted/50 transition-colors">
                    <td className="px-3 py-2 text-foreground">{r.input}</td>
                    <td className="px-3 py-2 text-foreground/80">{r.malicious ?? "—"}</td>
                    <td className="px-3 py-2 text-foreground/80">{r.suspicious ?? "—"}</td>
                    <td className="px-3 py-2 font-semibold">
                      {r.detection_ratio ? (
                        <span className={(r.malicious ?? 0) + (r.suspicious ?? 0) > 0 ? "text-destructive" : "text-accent"}>
                          {r.detection_ratio}
                        </span>
                      ) : "—"}
                    </td>
                    <td className="px-3 py-2 text-foreground/80">{r.country ?? "—"}</td>
                    <td className="px-3 py-2 text-foreground/80">{r.as_owner ?? "—"}</td>
                    <td className="px-3 py-2 text-foreground/80">{r.network ?? "—"}</td>
                    <td className="px-3 py-2">
                      {r.error ? (
                        <span className="inline-flex items-center gap-1 text-destructive">
                          <AlertTriangle className="w-3 h-3" />
                          {friendlyError(r.error)}
                        </span>
                      ) : (
                        <span className="text-accent">✓</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
};

export default IpChecker;
