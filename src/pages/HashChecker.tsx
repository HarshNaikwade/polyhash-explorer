import { CommandBar } from "@/components/CommandBar";
import { ResultsTable, type ColumnDef } from "@/components/ResultsTable";
import { QuotaWarning } from "@/components/QuotaWarning";
import { ProgressBar } from "@/components/ProgressBar";
import { LookupActions } from "@/components/LookupActions";
import { useLookup } from "@/hooks/use-lookup";
import { useSeo } from "@/hooks/use-seo";

const SEO_JSONLD = {
  "@context": "https://schema.org",
  "@type": "SoftwareApplication",
  name: "ThreatLens Hash Checker",
  applicationCategory: "SecurityApplication",
  operatingSystem: "Web",
  url: "https://soctool.lovable.app/hash-checker",
  offers: { "@type": "Offer", price: "0", priceCurrency: "USD" },
};

export interface HashResult {
  input: string;
  md5: string | null;
  sha1: string | null;
  sha256: string | null;
  file_name: string | null;
  malicious: number | null;
  suspicious: number | null;
  total_engines: number | null;
  detection_ratio: string | null;
  error: string | null;
}

const COLUMNS: ColumnDef[] = [
  { key: "input", label: "Input Hash" },
  { key: "md5", label: "MD5" },
  { key: "sha1", label: "SHA-1" },
  { key: "sha256", label: "SHA-256" },
  { key: "file_name", label: "File / Program", fallback: "Unknown" },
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
];

const CSV_HEADERS = [
  { key: "input", label: "Input Hash" },
  { key: "md5", label: "MD5" },
  { key: "sha1", label: "SHA-1" },
  { key: "sha256", label: "SHA-256" },
  { key: "file_name", label: "File / Program" },
  { key: "detection_ratio", label: "Detection Ratio" },
  { key: "error", label: "Error" },
];

const HashChecker = () => {
  useSeo({
    title: "Hash Reputation Lookup — ThreatLens",
    description: "Bulk MD5, SHA-1, and SHA-256 file hash reputation lookups via VirusTotal. Paste hashes and export results as CSV.",
    path: "/hash-checker",
    jsonLd: SEO_JSONLD,
  });
  const lookup = useLookup<HashResult>({
    type: "hash",
    storageKey: "hashLookupProgress",
    defaultProvider: "virustotal",
    csvHeaders: CSV_HEADERS,
    csvFilename: "hash_results.csv",
    csvFilter: (results, filterActive) =>
      filterActive
        ? results.filter((r) => (r.malicious ?? 0) + (r.suspicious ?? 0) > 0)
        : results,
  });

  return (
    <div className="space-y-4">
      <section aria-labelledby="hash-input-heading">
        <h2 id="hash-input-heading" className="sr-only">Hash input</h2>
        <CommandBar
          type="hash"
          placeholder={"Paste hashes — one per line, comma, or semicolon separated\ne4d909c290d0fb1ca068ffaddf22cbd0\n5d41402abc4b2a76b9719d911017c592"}
          provider={lookup.provider}
          onProviderChange={lookup.setProvider}
          onValuesChange={lookup.setAllValues}
          providerLocked={lookup.loading}
        />
      </section>

      <LookupActions
        loading={lookup.loading}
        disabled={lookup.allValues.length === 0}
        count={lookup.allValues.length}
        uniqueCount={lookup.uniqueCount}
        label="hash"
        progress={lookup.progress}
        hasResults={lookup.results.length > 0}
        onAction={lookup.loading ? lookup.handleStop : lookup.handleLookup}
        onExport={lookup.handleExportCSV}
        filterLabel="Malicious only"
        filterActive={lookup.filterActive}
        onFilterChange={lookup.setFilterActive}
      />

      {lookup.loading && (
        <ProgressBar
          completed={lookup.progress.completed}
          total={lookup.progress.total}
          totalIndicators={lookup.allValues.length}
        />
      )}
      {lookup.quotaExceeded && <QuotaWarning />}
      {lookup.results.length > 0 && (
        <section aria-labelledby="hash-results-heading">
          <h2 id="hash-results-heading" className="sr-only">Hash lookup results</h2>
          <ResultsTable results={lookup.results} columns={COLUMNS} />
        </section>
      )}
    </div>
  );
};

export default HashChecker;
