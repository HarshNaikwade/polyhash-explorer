import type { HashResult } from "@/pages/HashChecker";
import { AlertTriangle } from "lucide-react";

interface HashResultsProps {
  results: HashResult[];
  columns: string[];
}

const COLUMN_LABELS: Record<string, string> = {
  md5: "MD5",
  sha1: "SHA-1",
  sha256: "SHA-256",
};

export const HashResults = ({ results, columns }: HashResultsProps) => {
  return (
    <div className="border border-border rounded-md overflow-hidden">
      <div className="overflow-x-auto">
        <table className="w-full text-xs font-mono">
          <thead>
            <tr className="bg-muted">
              <th className="text-left px-3 py-2 text-muted-foreground font-semibold">Input Hash</th>
              {columns.map((c) => (
                <th key={c} className="text-left px-3 py-2 text-muted-foreground font-semibold">
                  {COLUMN_LABELS[c] ?? c}
                </th>
              ))}
              <th className="text-left px-3 py-2 text-muted-foreground font-semibold">Detection</th>
              <th className="text-left px-3 py-2 text-muted-foreground font-semibold">Status</th>
            </tr>
          </thead>
          <tbody>
            {results.map((r, i) => (
              <tr key={i} className="border-t border-border hover:bg-muted/50 transition-colors">
                <td className="px-3 py-2 text-foreground max-w-[200px] truncate">{r.input}</td>
                {columns.map((c) => {
                  const val = r[c as keyof HashResult];
                  return (
                    <td key={c} className="px-3 py-2 text-foreground/80 max-w-[200px] truncate">
                      {val ?? "—"}
                    </td>
                  );
                })}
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
                      {r.error === "QUOTA_EXCEEDED" ? "Quota exceeded" : r.error}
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
