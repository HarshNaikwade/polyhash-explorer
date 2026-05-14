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
  name: "ThreatLens Domain Checker",
  applicationCategory: "SecurityApplication",
  operatingSystem: "Web",
  url: "https://soctool.lovable.app/domain-checker",
  offers: { "@type": "Offer", price: "0", priceCurrency: "USD" },
};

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
  {
    key: "detection_ratio",
    label: "Detection Score",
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
  { key: "detection_ratio", label: "Detection Score" },
  { key: "categories", label: "Categories" },
  { key: "reputation", label: "Reputation" },
  { key: "error", label: "Error" },
];

const DomainChecker = () => {
  useSeo({
    title: "Domain Reputation Lookup — ThreatLens",
    description: "Bulk domain reputation lookups via VirusTotal. Review detection scores, categories, and reputation, then export as CSV.",
    path: "/domain-checker",
    jsonLd: SEO_JSONLD,
  });
  const lookup = useLookup<DomainResult>({
    type: "domain",
    storageKey: "domainLookupResults",
    defaultProvider: "virustotal",
    csvHeaders: CSV_HEADERS,
    csvFilename: "domain_results.csv",
  });

  return (
    <div className="space-y-4">
      <section aria-labelledby="domain-input-heading">
        <h2 id="domain-input-heading" className="sr-only">Domain input</h2>
        <CommandBar
          type="domain"
          placeholder={"Paste domains — one per line\nexample.com\nmalicious-domain.xyz"}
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
      {lookup.results.length > 0 && (
        <section aria-labelledby="domain-results-heading">
          <h2 id="domain-results-heading" className="sr-only">Domain lookup results</h2>
          <ResultsTable results={lookup.results} columns={COLUMNS} />
        </section>
      )}
    </div>
  );
};

export default DomainChecker;
