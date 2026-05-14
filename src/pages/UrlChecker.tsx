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
  name: "ThreatLens URL Checker",
  applicationCategory: "SecurityApplication",
  operatingSystem: "Web",
  url: "https://soctool.lovable.app/url-checker",
  offers: { "@type": "Offer", price: "0", priceCurrency: "USD" },
};

export interface UrlResult {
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
  { key: "input", label: "URL" },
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
  { key: "input", label: "URL" },
  { key: "detection_ratio", label: "Detection Score" },
  { key: "categories", label: "Categories" },
  { key: "reputation", label: "Reputation" },
  { key: "error", label: "Error" },
];

const UrlChecker = () => {
  useSeo({
    title: "URL Reputation Lookup — ThreatLens",
    description: "Bulk URL reputation lookups via VirusTotal. Inspect detection scores, categories, and reputation, then export as CSV.",
    path: "/url-checker",
    jsonLd: SEO_JSONLD,
  });
  const lookup = useLookup<UrlResult>({
    type: "url",
    storageKey: "urlLookupResults",
    defaultProvider: "virustotal",
    csvHeaders: CSV_HEADERS,
    csvFilename: "url_results.csv",
  });

  return (
    <div className="space-y-4">
      <section aria-labelledby="url-input-heading">
        <h2 id="url-input-heading" className="sr-only">URL input</h2>
        <CommandBar
          type="url"
          placeholder={"Paste URLs — one per line\nhttps://example.com\nhttp://malicious-site.xyz"}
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
        label="URL"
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
        <section aria-labelledby="url-results-heading">
          <h2 id="url-results-heading" className="sr-only">URL lookup results</h2>
          <ResultsTable results={lookup.results} columns={COLUMNS} />
        </section>
      )}
    </div>
  );
};

export default UrlChecker;
