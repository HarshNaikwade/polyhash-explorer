import { useState, useCallback } from "react";
import { HashInput } from "@/components/HashInput";
import { HashOptions } from "@/components/HashOptions";
import { HashResults } from "@/components/HashResults";
import { QuotaWarning } from "@/components/QuotaWarning";
import { supabase } from "@/integrations/supabase/client";
import { Shield, Terminal } from "lucide-react";
import { Checkbox } from "@/components/ui/checkbox";

export interface HashResult {
  input_hash: string;
  md5: string | null;
  sha1: string | null;
  sha256: string | null;
  malicious: number | null;
  suspicious: number | null;
  total_engines: number | null;
  detection_ratio: string | null;
  error: string | null;
}

const Index = () => {
  const [hashes, setHashes] = useState<string[]>([]);
  const [selectedColumns, setSelectedColumns] = useState<string[]>(["md5", "sha1", "sha256"]);
  const [results, setResults] = useState<HashResult[]>([]);
  const [loading, setLoading] = useState(false);
  const [quotaExceeded, setQuotaExceeded] = useState(false);
  const [progress, setProgress] = useState(0);
  const [maliciousOnly, setMaliciousOnly] = useState(false);

  const handleLookup = useCallback(async () => {
    if (hashes.length === 0) return;
    setLoading(true);
    setResults([]);
    setQuotaExceeded(false);
    setProgress(0);

    try {
      const { data, error } = await supabase.functions.invoke("lookup-hashes", {
        body: { hashes },
      });

      if (error) throw error;

      setResults(data.results);
      setQuotaExceeded(data.quotaExceeded ?? false);
      setProgress(100);
    } catch (e: any) {
      console.error("Lookup failed:", e);
    } finally {
      setLoading(false);
    }
  }, [hashes]);

  const handleExportCSV = useCallback(() => {
    if (results.length === 0) return;

    let exportResults = results;
    if (maliciousOnly) {
      exportResults = results.filter((r) => (r.malicious ?? 0) + (r.suspicious ?? 0) > 0);
    }

    const headers = ["input_hash", ...selectedColumns, "detection_ratio", "error"];
    const rows = exportResults.map((r) =>
      headers.map((h) => {
        const val = r[h as keyof HashResult];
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
    <div className="min-h-screen bg-background scanline">
      <div className="container max-w-4xl py-12 px-4">
        {/* Header */}
        <div className="mb-10 text-center">
          <div className="inline-flex items-center gap-3 mb-4">
            <Shield className="w-8 h-8 text-primary animate-pulse-glow" />
            <h1 className="text-4xl font-bold font-display tracking-tight text-foreground glow-text">
              Hash Resolver
            </h1>
            <Terminal className="w-8 h-8 text-primary animate-pulse-glow" />
          </div>
          <p className="text-muted-foreground font-mono text-sm">
            Resolve file hashes via VirusTotal — export as CSV
          </p>
        </div>

        {quotaExceeded && <QuotaWarning />}

        <div className="space-y-6">
          <HashInput onHashesChange={setHashes} />
          <HashOptions selected={selectedColumns} onChange={setSelectedColumns} />

          <div className="flex gap-3">
            <button
              onClick={handleLookup}
              disabled={loading || hashes.length === 0}
              className="flex-1 py-3 rounded-md font-mono text-sm font-semibold bg-primary text-primary-foreground hover:opacity-90 disabled:opacity-40 transition-all glow-primary"
            >
              {loading ? `Processing... (${hashes.length} hashes)` : `Lookup ${hashes.length} hash${hashes.length !== 1 ? "es" : ""}`}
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

          {loading && (
            <div className="w-full h-1 bg-muted rounded-full overflow-hidden">
              <div className="h-full bg-primary animate-pulse-glow rounded-full" style={{ width: "60%" }} />
            </div>
          )}

          {results.length > 0 && <HashResults results={results} columns={selectedColumns} />}
        </div>
      </div>
    </div>
  );
};

export default Index;
