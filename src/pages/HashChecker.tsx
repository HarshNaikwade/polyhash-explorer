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
  /* MalwareBazaar */
  signature?: string | null;
  first_seen?: string | null;
  tags?: string | null;
  /* CIRCL hashlookup */
  known_good?: boolean;
  trust?: number | null;
  source?: string | null;
  /* AlienVault OTX */
  pulse_count?: number | null;
  categories?: string | null;
  error: string | null;
  _provider?: string;
}

function getDetection(
  row: HashResult,
  fallbackProvider: string
): { display: string; severity: "bad" | "warn" | "ok" | "muted" } {
  const providerId = row._provider ?? fallbackProvider;

  if (providerId === "malwarebazaar") {
    // Presence in MalwareBazaar means it IS malware
    return {
      display: row.signature ? `Malware: ${row.signature}` : "Listed as malware",
      severity: "bad",
    };
  }

  if (providerId === "circl") {
    if (row.known_good) {
      return {
        display: row.trust != null ? `Known good (trust ${row.trust})` : "Known good",
        severity: "ok",
      };
    }
    return { display: "Not in known-good set", severity: "muted" };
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

function getColumns(providerId: string): ColumnDef<HashResult>[] {
  return [
    {
      key: "input",
      label: "Input Hash",
      render: (val, row) => (
        <span className="inline-flex items-center gap-2">
          <span className="truncate">{val}</span>
          <ProviderBadge providerId={row._provider} />
        </span>
      ),
    },
    { key: "md5", label: "MD5" },
    { key: "sha1", label: "SHA-1" },
    { key: "sha256", label: "SHA-256" },
    { key: "file_name", label: "File / Program", fallback: "Unknown" },
    {
      key: "detection_ratio",
      label: "Detection",
      render: (_val, row) => {
        const { display, severity } = getDetection(row, providerId);
        return <span className={SEVERITY_CLASSES[severity]}>{display}</span>;
      },
    },
  ];
}

const CSV_HEADERS = [
  { key: "input", label: "Input Hash" },
  { key: "provider", label: "Provider" },
  { key: "md5", label: "MD5" },
  { key: "sha1", label: "SHA-1" },
  { key: "sha256", label: "SHA-256" },
  { key: "file_name", label: "File / Program" },
  { key: "detection", label: "Detection" },
  { key: "error", label: "Error" },
];

/** "Malicious" per provider: VT detections, MalwareBazaar listing, or OTX pulses. */
function isMaliciousRow(r: HashResult): boolean {
  return (
    (r.malicious ?? 0) + (r.suspicious ?? 0) > 0 ||
    !!r.signature ||
    (r.pulse_count ?? 0) > 0
  );
}

const HashChecker = () => {
  useSeo({
    title: "Hash Reputation Lookup — ThreatLens",
    description: "Bulk MD5, SHA-1, and SHA-256 file hash reputation lookups via VirusTotal, MalwareBazaar, CIRCL Hashlookup, and AlienVault OTX. Paste hashes and export results as CSV.",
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
      filterActive ? results.filter(isMaliciousRow) : results,
    csvTransform: (results, provider) =>
      results.map((r) => ({
        ...r,
        provider: PROVIDER_LABELS[r._provider ?? provider] ?? (r._provider ?? provider),
        detection: getDetection(r, provider).display,
      })),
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
          <ResultsTable results={lookup.results} columns={getColumns(lookup.provider)} />
        </section>
      )}
    </div>
  );
};

export default HashChecker;
