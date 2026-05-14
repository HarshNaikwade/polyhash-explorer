import { CommandBar } from "@/components/CommandBar";
import { ResultsTable, type ColumnDef } from "@/components/ResultsTable";
import { QuotaWarning } from "@/components/QuotaWarning";
import { ProgressBar } from "@/components/ProgressBar";
import { LookupActions } from "@/components/LookupActions";
import { useLookup } from "@/hooks/use-lookup";
import { useSeo } from "@/hooks/use-seo";
import { PROVIDER_LABELS } from "@/api/providers";

const SEO_JSONLD = {
  "@context": "https://schema.org",
  "@type": "SoftwareApplication",
  name: "ThreatLens IP Checker",
  applicationCategory: "SecurityApplication",
  operatingSystem: "Web",
  url: "https://soctool.lovable.app/ip-checker",
  offers: { "@type": "Offer", price: "0", priceCurrency: "USD" },
};

export interface IpResult {
  input: string;
  malicious: number | null;
  suspicious: number | null;
  total_engines: number | null;
  detection_ratio: string | null;
  country: string | null;
  as_owner: string | null;
  abuse_confidence_score: number | null;
  error: string | null;
  /** Provider that produced this row (added by useLookup) */
  _provider?: string;
}

function getDetectionScore(
  row: IpResult,
  fallbackProvider: string
): { display: string; severity: "bad" | "warn" | "ok" } {
  const providerId = row._provider ?? fallbackProvider;
  if (providerId === "abuseipdb") {
    const score = row.abuse_confidence_score;
    if (score === null || score === undefined) return { display: "—", severity: "ok" };
    return {
      display: `${score}%`,
      severity: score > 50 ? "bad" : score > 0 ? "warn" : "ok",
    };
  }
  if (row.detection_ratio) {
    const bad = (row.malicious ?? 0) + (row.suspicious ?? 0);
    return {
      display: row.detection_ratio,
      severity: bad > 0 ? "bad" : "ok",
    };
  }
  return { display: "—", severity: "ok" };
}

const SEVERITY_CLASSES = {
  bad: "text-destructive",
  warn: "text-warning",
  ok: "text-accent",
} as const;

const PROVIDER_BADGES: Record<string, { label: string; className: string }> = {
  virustotal: {
    label: "VirusTotal",
    className: "bg-primary/15 text-primary border border-primary/30",
  },
  abuseipdb: {
    label: "AbuseIPDB",
    className: "bg-accent/15 text-accent border border-accent/30",
  },
};

function ProviderBadge({ providerId }: { providerId?: string }) {
  if (!providerId) return null;
  const cfg = PROVIDER_BADGES[providerId] ?? {
    label: providerId,
    className: "bg-muted text-muted-foreground border border-border",
  };
  return (
    <span
      className={`inline-flex items-center rounded-md px-1.5 py-0.5 text-[9px] font-semibold uppercase tracking-wider ${cfg.className}`}
      title={`Validated by ${cfg.label}`}
    >
      {cfg.label}
    </span>
  );
}

function getColumns(providerId: string): ColumnDef[] {
  return [
    {
      key: "input",
      label: "IP",
      render: (val, row) => (
        <span className="inline-flex items-center gap-2">
          <span className="truncate">{val}</span>
          <ProviderBadge providerId={row._provider} />
        </span>
      ),
    },
    {
      key: "detection_score",
      label: "Score",
      render: (_val, row) => {
        const { display, severity } = getDetectionScore(row, providerId);
        return <span className={SEVERITY_CLASSES[severity]}>{display}</span>;
      },
    },
    { key: "country", label: "Country" },
    {
      key: "as_owner",
      label: "Owner / ISP",
      render: (_val, row) => row.as_owner || "—",
    },
  ];
}

const CSV_HEADERS = [
  { key: "input", label: "IP" },
  { key: "provider", label: "Provider" },
  { key: "detection_score", label: "Detection Score" },
  { key: "country", label: "Country" },
  { key: "as_owner", label: "Owner / ISP" },
  { key: "error", label: "Error" },
];

const IpChecker = () => {
  useSeo({
    title: "IP Address Reputation Lookup — ThreatLens",
    description: "Bulk IP reputation lookups via VirusTotal and AbuseIPDB. Get detection scores, country, owner, and export as CSV.",
    path: "/ip-checker",
    jsonLd: SEO_JSONLD,
  });
  const lookup = useLookup<IpResult>({
    type: "ip",
    storageKey: "ipLookupResults",
    defaultProvider: "virustotal",
    csvHeaders: CSV_HEADERS,
    csvFilename: "ip_results.csv",
    csvTransform: (results, provider) =>
      results.map((r) => ({
        ...r,
        provider: PROVIDER_LABELS[r._provider ?? provider] ?? (r._provider ?? provider),
        detection_score: getDetectionScore(r, provider).display,
        as_owner: r.as_owner || "",
      })),
  });

  return (
    <div className="space-y-4">
      <section aria-labelledby="ip-input-heading">
        <h2 id="ip-input-heading" className="sr-only">IP address input</h2>
        <CommandBar
          type="ip"
          placeholder={"Paste IPs — one per line\n8.8.8.8\n1.1.1.1\n185.220.101.1"}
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
        label="IP"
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
        <section aria-labelledby="ip-results-heading">
          <h2 id="ip-results-heading" className="sr-only">IP lookup results</h2>
          <ResultsTable results={lookup.results} columns={getColumns(lookup.provider)} />
        </section>
      )}
    </div>
  );
};

export default IpChecker;
