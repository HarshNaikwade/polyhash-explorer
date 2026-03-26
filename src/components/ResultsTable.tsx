import { AlertTriangle } from "lucide-react";

export interface ColumnDef {
  key: string;
  label: string;
  fallback?: string;
  render?: (value: any, row: any) => React.ReactNode;
}

interface ResultsTableProps {
  results: any[];
  columns: ColumnDef[];
}

export function friendlyError(err: string): string {
  if (err === "QUOTA_EXCEEDED") return "Quota exceeded";
  if (err.includes("Not a valid")) return err;
  if (err.includes("not found")) return err;
  if (err.includes("API error")) return err;
  if (err.includes("Failed to fetch") || err.includes("NetworkError")) return "Network error";
  if (err.includes("timed out") || err.includes("timeout")) return "Request timed out";
  return "Lookup failed";
}

export const ResultsTable = ({ results, columns }: ResultsTableProps) => {
  return (
    <div className="border border-border rounded-md overflow-hidden">
      <div className="overflow-x-auto">
        <table className="w-full text-xs font-mono">
          <thead>
            <tr className="bg-muted">
              {columns.map((c) => (
                <th key={c.key} className="text-left px-3 py-2 text-muted-foreground font-semibold">
                  {c.label}
                </th>
              ))}
              <th className="text-left px-3 py-2 text-muted-foreground font-semibold">Status</th>
            </tr>
          </thead>
          <tbody>
            {results.map((r, i) => (
              <tr key={i} className="border-t border-border hover:bg-muted/50 transition-colors">
                {columns.map((c) => {
                  if (c.render) {
                    return (
                      <td key={c.key} className="px-3 py-2 text-foreground/80 max-w-[200px] truncate">
                        {c.render(r[c.key], r)}
                      </td>
                    );
                  }
                  const val = r[c.key];
                  const display = val ?? (c.fallback || "—");
                  return (
                    <td key={c.key} className="px-3 py-2 text-foreground/80 max-w-[200px] truncate">
                      {display}
                    </td>
                  );
                })}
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
