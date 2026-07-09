import { AlertTriangle } from "lucide-react";

export interface ColumnDef<Row = Record<string, unknown>> {
  key: string;
  label: string;
  fallback?: string;
  render?: (value: React.ReactNode, row: Row) => React.ReactNode;
}

/** Minimum shape a result row must have; provider-specific fields ride along. */
interface BaseRow {
  input: string;
  error?: string | null;
}

interface ResultsTableProps<Row extends BaseRow> {
  results: Row[];
  columns: ColumnDef<Row>[];
}

export function friendlyError(err: string): string {
  if (err === "QUOTA_EXCEEDED") return "Quota exceeded";
  if (err === "RATE_LIMITED") return "Rate limited — retrying";
  if (err.includes("Not a valid")) return err;
  if (err.includes("not found")) return err;
  if (err.includes("skipped")) return err;
  if (err.includes("API error")) return err;
  if (err.includes("Failed to fetch") || err.includes("NetworkError")) return "Network error";
  if (err.includes("timed out") || err.includes("timeout")) return "Request timed out";
  return "Lookup failed";
}

export const ResultsTable = <Row extends BaseRow>({ results, columns }: ResultsTableProps<Row>) => {
  return (
    <div className="glass rounded-xl overflow-hidden">
      <div className="overflow-x-auto -webkit-overflow-scrolling-touch">
        <table className="w-full text-xs font-mono" role="table">
          <thead>
            <tr className="border-b border-border/30">
              {columns.map((c) => (
                <th
                  key={c.key}
                  scope="col"
                  className="text-left px-3 sm:px-4 py-3 text-muted-foreground font-semibold uppercase tracking-wider text-[10px] whitespace-nowrap"
                >
                  {c.label}
                </th>
              ))}
              <th
                scope="col"
                className="text-left px-3 sm:px-4 py-3 text-muted-foreground font-semibold uppercase tracking-wider text-[10px]"
              >
                Status
              </th>
            </tr>
          </thead>
          <tbody>
            {results.map((r, i) => (
              <tr
                key={`${r.input}-${i}`}
                className="border-t border-border/20 hover:bg-muted/30 transition-colors"
              >
                {columns.map((c) => {
                  const val = (r as Record<string, unknown>)[c.key] as React.ReactNode;
                  if (c.render) {
                    return (
                      <td
                        key={c.key}
                        className="px-3 sm:px-4 py-2.5 text-foreground/80 max-w-[180px] sm:max-w-[220px] truncate"
                      >
                        {c.render(val, r)}
                      </td>
                    );
                  }
                  const display = val ?? (c.fallback || "—");
                  return (
                    <td
                      key={c.key}
                      className="px-3 sm:px-4 py-2.5 text-foreground/80 max-w-[180px] sm:max-w-[220px] truncate"
                      title={typeof display === "string" ? display : undefined}
                    >
                      {display}
                    </td>
                  );
                })}
                <td className="px-3 sm:px-4 py-2.5">
                  {r.error ? (
                    <span className="inline-flex items-center gap-1 text-destructive whitespace-nowrap">
                      <AlertTriangle className="w-3 h-3 shrink-0" aria-hidden />
                      {friendlyError(r.error)}
                    </span>
                  ) : (
                    <span className="text-accent" aria-label="Success">✓</span>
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
