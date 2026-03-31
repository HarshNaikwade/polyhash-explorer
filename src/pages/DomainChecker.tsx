import { CommandBar } from "@/components/CommandBar";
import { ResultsTable, type ColumnDef } from "@/components/ResultsTable";
import { QuotaWarning } from "@/components/QuotaWarning";
import { ProgressBar } from "@/components/ProgressBar";
import { LookupActions } from "@/components/LookupActions";
import { useLookup } from "@/hooks/use-lookup";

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
      ) : (
        "—"
      ),
  },
  { key: "categories", label: "Categories" },
  { key: "reputation", label: "Reputation" },
];

const CSV_HEADERS = [
  { key: "input", label: "Domain" },
  { key: "malicious", label: "Malicious" },
  { key: "suspicious", label: "Suspicious" },
  { key: "detection_ratio", label: "Detection Ratio" },
  { key: "categories", label: "Categories" },
  { key: "reputation", label: "Reputation" },
  { key: "error", label: "Error" },
];

const DomainChecker = () => {
  const lookup = useLookup<DomainResult>({
    type: "domain",
    storageKey: "domainLookupResults",
    defaultProvider: "virustotal",
    csvHeaders: CSV_HEADERS,
    csvFilename: "domain_results.csv",
  });

  return (
    <div className="space-y-4">
      <CommandBar
        type="domain"
        placeholder={"Paste domains — one per line\nexample.com\nmalicious-domain.xyz"}
        provider={lookup.provider}
        onProviderChange={lookup.setProvider}
        onValuesChange={lookup.setAllValues}
      />

      <LookupActions
        loading={lookup.loading}
        disabled={lookup.allValues.length === 0}
        count={lookup.allValues.length}
        uniqueCount={lookup.uniqueCount}
        label="domain"
        progress={lookup.progress}
        hasResults={lookup.results.length > 0}
        onAction={lookup.loading ? lookup.handleStop : lookup.handleLookup}
        onExport={lookup.handleExportCSV}
      />

      {lookup.loading && (
        <ProgressBar
          completed={lookup.progress.completed}
          total={lookup.progress.total}
          totalIndicators={lookup.allValues.length}
        />
      )}
      {lookup.quotaExceeded && <QuotaWarning />}
      {lookup.results.length > 0 && <ResultsTable results={lookup.results} columns={COLUMNS} />}
    </div>
  );
};

export default DomainChecker;
