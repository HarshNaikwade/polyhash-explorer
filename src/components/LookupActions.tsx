import { memo } from "react";
import { Download, Play, Square } from "lucide-react";
import { Checkbox } from "@/components/ui/checkbox";

interface LookupActionsProps {
  loading: boolean;
  disabled: boolean;
  count: number;
  uniqueCount: number;
  label: string;
  progress: { completed: number; total: number };
  hasResults: boolean;
  onAction: () => void;
  onExport: () => void;
  /** Optional malicious-only filter */
  filterLabel?: string;
  filterActive?: boolean;
  onFilterChange?: (v: boolean) => void;
}

export const LookupActions = memo(function LookupActions({
  loading,
  disabled,
  count,
  uniqueCount,
  label,
  progress,
  hasResults,
  onAction,
  onExport,
  filterLabel,
  filterActive,
  onFilterChange,
}: LookupActionsProps) {
  return (
    <div className="flex flex-wrap gap-3">
      <button
        onClick={onAction}
        disabled={!loading && disabled}
        className={`flex-1 min-w-0 py-3 rounded-xl font-mono text-sm font-semibold transition-all inline-flex items-center justify-center gap-2 ${
          loading
            ? "glass !border-destructive/40 text-destructive hover:!bg-destructive/10"
            : "bg-primary text-primary-foreground hover:opacity-90 disabled:opacity-40 glow-primary"
        }`}
        aria-label={loading ? "Stop lookup" : `Start ${label} lookup`}
      >
        {loading ? (
          <>
            <Square className="w-3.5 h-3.5" aria-hidden />
            <span className="truncate">
              Stop ({progress.completed}/{progress.total})
            </span>
          </>
        ) : (
          <>
            <Play className="w-3.5 h-3.5" aria-hidden />
            <span className="truncate">
              Check {count} {label}
              {count !== 1 ? "s" : ""}
              {count !== uniqueCount ? ` (${uniqueCount} unique)` : ""}
            </span>
          </>
        )}
      </button>

      {hasResults && (
        <div className="flex items-center gap-3 sm:gap-4">
          {filterLabel && onFilterChange && (
            <div className="flex items-center gap-2">
              <Checkbox
                id="filter-toggle"
                checked={filterActive}
                onCheckedChange={(v) => onFilterChange(v === true)}
              />
              <label
                htmlFor="filter-toggle"
                className="text-xs font-mono text-muted-foreground cursor-pointer whitespace-nowrap"
              >
                {filterLabel}
              </label>
            </div>
          )}
          <button
            onClick={onExport}
            className="px-4 sm:px-5 py-3 rounded-xl font-mono text-sm font-semibold glass !border-accent/30 text-accent hover:!bg-accent/10 transition-all inline-flex items-center gap-2 whitespace-nowrap"
            aria-label="Export results to CSV"
          >
            <Download className="w-3.5 h-3.5" aria-hidden />
            CSV
          </button>
        </div>
      )}
    </div>
  );
});
