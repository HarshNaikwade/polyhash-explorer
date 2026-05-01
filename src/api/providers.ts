// Provider configuration for modular threat intelligence lookups

export type LookupType = "hash" | "ip" | "url" | "domain";

export interface ProviderConfig {
  id: string;
  name: string;
  types: LookupType[];
  edgeFunction: string;
  /** True for providers with strict daily/per-minute caps that need batched serial calls. */
  rateLimited: boolean;
}

export const PROVIDERS: ProviderConfig[] = [
  {
    id: "virustotal",
    name: "VirusTotal",
    types: ["hash", "ip", "url", "domain"],
    edgeFunction: "lookup-hashes",
    rateLimited: true,
  },
  {
    id: "abuseipdb",
    name: "AbuseIPDB",
    types: ["ip"],
    edgeFunction: "lookup-abuseipdb",
    rateLimited: false,
  },
];

export const PROVIDER_LABELS: Record<string, string> = Object.fromEntries(
  PROVIDERS.map((p) => [p.id, p.name])
);

export function getProvidersForType(type: LookupType): ProviderConfig[] {
  return PROVIDERS.filter((p) => p.types.includes(type));
}

export function getProvider(id: string): ProviderConfig | undefined {
  return PROVIDERS.find((p) => p.id === id);
}
