import { useState } from "react";
import { CommandBar } from "@/components/CommandBar";
import { ResultsTable, type ColumnDef } from "@/components/ResultsTable";
import { QuotaWarning } from "@/components/QuotaWarning";
import { ProgressBar } from "@/components/ProgressBar";
import { LookupActions } from "@/components/LookupActions";
import { ProviderBadge } from "@/components/ProviderBadge";
import { Checkbox } from "@/components/ui/checkbox";
import { useLookup } from "@/hooks/use-lookup";
import { useSeo } from "@/hooks/use-seo";
import { PROVIDER_LABELS } from "@/api/providers";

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
  /* URLhaus */
  listed?: boolean;
  threat?: string | null;
  url_status?: string | null;
  /* AlienVault OTX */
  pulse_count?: number | null;
  error: string | null;
  _provider?: string;
}

function getDetection(
  row: UrlResult,
  fallbackProvider: string
): { display: string; severity: "bad" | "warn" | "ok" | "muted" } {
  const providerId = row._provider ?? fallbackProvider;

  if (providerId === "urlhaus") {
    if (!row.listed) return { display: "Not listed", severity: "ok" };
    const label = row.threat ?? "listed";
    return {
      display: row.url_status ? `${label} (${row.url_status})` : label,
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

function getColumns(providerId: string): ColumnDef<UrlResult>[] {
  return [
    {
      key: "input",
      label: "URL",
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
  { key: "input", label: "URL" },
  { key: "provider", label: "Provider" },
  { key: "detection", label: "Detection Score" },
  { key: "categories", label: "Categories" },
  { key: "reputation", label: "Reputation" },
  { key: "error", label: "Error" },
];

const UrlChecker = () => {
  useSeo({
    title: "URL Reputation Lookup — ThreatLens",
    description: "Bulk URL reputation lookups via VirusTotal, URLhaus, and AlienVault OTX. Inspect detection scores, categories, and reputation, then export as CSV.",
    path: "/url-checker",
    jsonLd: SEO_JSONLD,
  });
  const [allowSubmit, setAllowSubmit] = useState(false);
  const lookup = useLookup<UrlResult>({
    type: "url",
    storageKey: "urlLookupResults",
    defaultProvider: "virustotal",
    csvHeaders: CSV_HEADERS,
    csvFilename: "url_results.csv",
    requestExtras: { allowSubmit },
    csvTransform: (results, provider) =>
      results.map((r) => ({
        ...r,
        provider: PROVIDER_LABELS[r._provider ?? provider] ?? (r._provider ?? provider),
        detection: getDetection(r, provider).display,
      })),
  });

  return (
    <div className="space-y-4">
      <section aria-labelledby="url-input-heading">
        <h2 id="url-input-heading" className="sr-only">URL input</h2>
        <CommandBar
          type="url"
          placeholder={"Paste URLs — one per line (defanged like hxxps://evil[.]com works too)\nhttps://example.com\nhttp://malicious-site.xyz"}
          provider={lookup.provider}
          onProviderChange={lookup.setProvider}
          onValuesChange={lookup.setAllValues}
          providerLocked={lookup.loading}
        />
      </section>

      {lookup.provider === "virustotal" && (
        <div className="flex items-start gap-2 px-1">
          <Checkbox
            id="allow-submit"
            checked={allowSubmit}
            disabled={lookup.loading}
            onCheckedChange={(v) => setAllowSubmit(v === true)}
            className="mt-0.5"
          />
          <label
            htmlFor="allow-submit"
            className="text-xs font-mono text-muted-foreground cursor-pointer leading-snug"
          >
            Submit unknown URLs to VirusTotal for scanning
            <span className="block text-[10px] text-warning/80 mt-0.5">
              Warning: submitted URLs become publicly visible to all VirusTotal users. Leave off for
              internal or sensitive URLs.
            </span>
          </label>
        </div>
      )}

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
          <ResultsTable results={lookup.results} columns={getColumns(lookup.provider)} />
        </section>
      )}
    </div>
  );
};

export default UrlChecker;
