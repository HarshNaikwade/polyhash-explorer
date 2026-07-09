import { CommandBar } from "@/components/CommandBar";
import { ResultsTable, type ColumnDef } from "@/components/ResultsTable";
import { QuotaWarning } from "@/components/QuotaWarning";
import { ProgressBar } from "@/components/ProgressBar";
import { LookupActions } from "@/components/LookupActions";
import { ProviderBadge } from "@/components/ProviderBadge";
import { useLookup } from "@/hooks/use-lookup";
import { useSeo } from "@/hooks/use-seo";
import { PROVIDER_LABELS } from "@/api/providers";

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
  /* URLhaus host lookup */
  listed?: boolean;
  url_count?: number | null;
  /* AlienVault OTX */
  pulse_count?: number | null;
  error: string | null;
  _provider?: string;
}

function getDetection(
  row: DomainResult,
  fallbackProvider: string
): { display: string; severity: "bad" | "warn" | "ok" | "muted" } {
  const providerId = row._provider ?? fallbackProvider;

  if (providerId === "urlhaus") {
    if (!row.listed) return { display: "Not listed", severity: "ok" };
    const n = row.url_count ?? 0;
    return {
      display: `${n} malware URL${n === 1 ? "" : "s"}`,
      severity: "bad",
    };
  }

  if (providerId === "otx") {
    const n = row.pulse_count ?? 0;
    return {
      display: `${n} pulse${n === 1 ? "" : "s"}`,
      severity: n > 0 ? "bad" : "ok",
    };
  }

  if (row.detection_ratio) {
    const bad = (row.malicious ?? 0) + (row.suspicious ?? 0);
    return { display: row.detection_ratio, severity: bad > 0 ? "bad" : "ok" };
  }
  return { display: "—", severity: "muted" };
}

const SEVERITY_CLASSES = {
  bad: "text-destructive",
  warn: "text-warning",
  ok: "text-accent",
  muted: "text-muted-foreground",
} as const;

function getColumns(providerId: string): ColumnDef<DomainResult>[] {
  return [
    {
      key: "input",
      label: "Domain",
      render: (val, row) => (
        <span className="inline-flex items-center gap-2">
          <span className="truncate">{val}</span>
          <ProviderBadge providerId={row._provider} />
        </span>
      ),
    },
    {
      key: "detection_ratio",
      label: "Detection Score",
      render: (_val, row) => {
        const { display, severity } = getDetection(row, providerId);
        return <span className={SEVERITY_CLASSES[severity]}>{display}</span>;
      },
    },
    { key: "categories", label: "Categories" },
    { key: "reputation", label: "Reputation" },
  ];
}

const CSV_HEADERS = [
  { key: "input", label: "Domain" },
  { key: "provider", label: "Provider" },
  { key: "detection", label: "Detection Score" },
  { key: "categories", label: "Categories" },
  { key: "reputation", label: "Reputation" },
  { key: "error", label: "Error" },
];

const DomainChecker = () => {
  useSeo({
    title: "Domain Reputation Lookup — ThreatLens",
    description: "Bulk domain reputation lookups via VirusTotal, URLhaus, and AlienVault OTX. Review detection scores, categories, and reputation, then export as CSV.",
    path: "/domain-checker",
    jsonLd: SEO_JSONLD,
  });
  const lookup = useLookup<DomainResult>({
    type: "domain",
    storageKey: "domainLookupResults",
    defaultProvider: "virustotal",
    csvHeaders: CSV_HEADERS,
    csvFilename: "domain_results.csv",
    csvTransform: (results, provider) =>
      results.map((r) => ({
        ...r,
        provider: PROVIDER_LABELS[r._provider ?? provider] ?? (r._provider ?? provider),
        detection: getDetection(r, provider).display,
      })),
  });

  return (
    <div className="space-y-4">
      <section aria-labelledby="domain-input-heading">
        <h2 id="domain-input-heading" className="sr-only">Domain input</h2>
        <CommandBar
          type="domain"
          placeholder={"Paste domains — one per line (defanged like evil[.]com works too)\nexample.com\nmalicious-domain.xyz"}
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
          <ResultsTable results={lookup.results} columns={getColumns(lookup.provider)} />
        </section>
      )}
    </div>
  );
};

export default DomainChecker;
