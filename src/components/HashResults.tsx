import type { HashResult } from "@/pages/HashChecker";
import { AlertTriangle } from "lucide-react";

interface HashResultsProps {
  results: HashResult[];
}

function friendlyError(err: string): string {
  if (err === "QUOTA_EXCEEDED") return "Quota exceeded";
  if (err.includes("Not a valid")) return err;
  if (err.includes("not found")) return err;
  if (err.includes("API error")) return err;
  if (err.includes("Failed to fetch") || err.includes("NetworkError")) return "Network error";
  if (err.includes("timed out") || err.includes("timeout")) return "Request timed out";
  return "Lookup failed";
}

export const HashResults = ({ results }: HashResultsProps) => {
  return (
    <div className="border border-border rounded-md overflow-hidden">
      <div className="overflow-x-auto">
        <table className="w-full text-xs font-mono">
          <thead>
            <tr className="bg-muted">
              <th className="text-left px-3 py-2 text-muted-foreground font-semibold">Input Hash</th>
              <th className="text-left px-3 py-2 text-muted-foreground font-semibold">File / Program</th>
              <th className="text-left px-3 py-2 text-muted-foreground font-semibold">MD5</th>
              <th className="text-left px-3 py-2 text-muted-foreground font-semibold">SHA-1</th>
              <th className="text-left px-3 py-2 text-muted-foreground font-semibold">SHA-256</th>
              <th className="text-left px-3 py-2 text-muted-foreground font-semibold">Detection</th>
              <th className="text-left px-3 py-2 text-muted-foreground font-semibold">Status</th>
            </tr>
          </thead>
          <tbody>
            {results.map((r, i) => (
              <tr key={i} className="border-t border-border hover:bg-muted/50 transition-colors">
                <td className="px-3 py-2 text-foreground max-w-[200px] truncate">{r.input}</td>
                <td className="px-3 py-2 text-foreground/80 max-w-[200px] truncate">
                  {r.file_name ?? "Unknown"}
                </td>
                <td className="px-3 py-2 text-foreground/80 max-w-[200px] truncate">{r.md5 ?? "—"}</td>
                <td className="px-3 py-2 text-foreground/80 max-w-[200px] truncate">{r.sha1 ?? "—"}</td>
                <td className="px-3 py-2 text-foreground/80 max-w-[200px] truncate">{r.sha256 ?? "—"}</td>
                <td className="px-3 py-2 font-semibold">
                  {r.detection_ratio ? (
                    <span className={(r.malicious ?? 0) + (r.suspicious ?? 0) > 0 ? "text-destructive" : "text-accent"}>
                      {r.detection_ratio}
                    </span>
                  ) : "—"}
                </td>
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
  );
};
