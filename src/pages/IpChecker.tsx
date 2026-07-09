import { CommandBar } from "@/components/CommandBar";
import { ResultsTable, type ColumnDef } from "@/components/ResultsTable";
import { QuotaWarning } from "@/components/QuotaWarning";
import { ProgressBar } from "@/components/ProgressBar";
import { LookupActions } from "@/components/LookupActions";
import { ProviderBadge } from "@/components/ProviderBadge";
import { useLookup } from "@/hooks/use-lookup";
import { useSeo } from "@/hooks/use-seo";
import { PROVIDER_LABELS } from "@/api/providers";
import { isPrivateOrReservedIp } from "@/lookup/indicator-utils";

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
  /* GreyNoise */
  observed?: boolean;
  classification?: string | null;
  noise?: boolean;
  riot?: boolean;
  last_seen?: string | null;
  /* Shodan InternetDB */
  exposed?: boolean;
  ports?: string | null;
  vulns?: number | null;
  tags?: string | null;
  hostnames?: string | null;
  /* AlienVault OTX */
  pulse_count?: number | null;
  categories?: string | null;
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

  if (providerId === "greynoise") {
    if (!row.observed) return { display: "Not observed", severity: "ok" };
    const cls = row.classification ?? "unknown";
    const display = row.riot ? `${cls} · RIOT` : row.noise ? `${cls} · noise` : cls;
    return {
      display,
      severity: cls === "malicious" ? "bad" : cls === "benign" ? "ok" : "warn",
    };
  }

  if (providerId === "internetdb") {
    if (!row.exposed) return { display: "No exposure data", severity: "ok" };
    const vulns = row.vulns ?? 0;
    const parts = [
      row.ports ? `ports: ${row.ports}` : "exposed",
      vulns > 0 ? `${vulns} CVE${vulns === 1 ? "" : "s"}` : null,
    ].filter(Boolean);
    return { display: parts.join(" · "), severity: vulns > 0 ? "bad" : "warn" };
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

function getColumns(providerId: string): ColumnDef<IpResult>[] {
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
      render: (_val, row) => row.as_owner || row.hostnames || "—",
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

/** Private/reserved IPs are answered locally — no provider has intel on them. */
function privateIpPreFilter(v: string): IpResult | null {
  if (!isPrivateOrReservedIp(v)) return null;
  return {
    input: v,
    malicious: null,
    suspicious: null,
    total_engines: null,
    detection_ratio: null,
    country: null,
    as_owner: null,
    abuse_confidence_score: null,
    error: "Private/reserved IP — skipped",
  };
}

const IpChecker = () => {
  useSeo({
    title: "IP Address Reputation Lookup — ThreatLens",
    description: "Bulk IP reputation lookups via VirusTotal, AbuseIPDB, GreyNoise, Shodan InternetDB, and AlienVault OTX. Get detection scores, exposure data, and export as CSV.",
    path: "/ip-checker",
    jsonLd: SEO_JSONLD,
  });
  const lookup = useLookup<IpResult>({
    type: "ip",
    storageKey: "ipLookupResults",
    defaultProvider: "virustotal",
    csvHeaders: CSV_HEADERS,
    csvFilename: "ip_results.csv",
    preFilter: privateIpPreFilter,
    csvTransform: (results, provider) =>
      results.map((r) => ({
        ...r,
        provider: PROVIDER_LABELS[r._provider ?? provider] ?? (r._provider ?? provider),
        detection_score: getDetectionScore(r, provider).display,
        as_owner: r.as_owner || r.hostnames || "",
      })),
  });

  return (
    <div className="space-y-4">
      <section aria-labelledby="ip-input-heading">
        <h2 id="ip-input-heading" className="sr-only">IP address input</h2>
        <CommandBar
          type="ip"
          placeholder={"Paste IPs — one per line (defanged like 185.220.101[.]1 works too)\n8.8.8.8\n1.1.1.1\n185.220.101.1"}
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
