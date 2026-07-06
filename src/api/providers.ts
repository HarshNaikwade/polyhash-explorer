// Provider configuration for modular threat intelligence lookups

export type LookupType = "hash" | "ip" | "url" | "domain";

export interface ProviderConfig {
  id: string;
  name: string;
  types: LookupType[];
  edgeFunction: string;
  /** True for providers with strict daily/per-minute caps that need batched serial calls. */
  rateLimited: boolean;
  /** True when the provider uses an API key — enables the bring-your-own-key option. */
  requiresKey: boolean;
}

export const PROVIDERS: ProviderConfig[] = [
  {
    id: "virustotal",
    name: "VirusTotal",
    types: ["hash", "ip", "url", "domain"],
    edgeFunction: "lookup-hashes",
    rateLimited: true,
    requiresKey: true,
  },
  {
    id: "abuseipdb",
    name: "AbuseIPDB",
    types: ["ip"],
    edgeFunction: "lookup-abuseipdb",
    rateLimited: false,
    requiresKey: true,
  },
  {
    id: "otx",
    name: "AlienVault OTX",
    types: ["hash", "ip", "url", "domain"],
    edgeFunction: "lookup-otx",
    rateLimited: false,
    requiresKey: true,
  },
  {
    id: "malwarebazaar",
    name: "MalwareBazaar",
    types: ["hash"],
    edgeFunction: "lookup-malwarebazaar",
    rateLimited: false,
    requiresKey: true,
  },
  {
    id: "circl",
    name: "CIRCL Hashlookup",
    types: ["hash"],
    edgeFunction: "lookup-circl",
    rateLimited: false,
    requiresKey: false,
  },
  {
    id: "urlhaus",
    name: "URLhaus",
    types: ["url", "domain"],
    edgeFunction: "lookup-urlhaus",
    rateLimited: false,
    requiresKey: true,
  },
  {
    id: "greynoise",
    name: "GreyNoise",
    types: ["ip"],
    edgeFunction: "lookup-greynoise",
    rateLimited: false,
    requiresKey: true,
  },
  {
    id: "internetdb",
    name: "Shodan InternetDB",
    types: ["ip"],
    edgeFunction: "lookup-internetdb",
    rateLimited: false,
    requiresKey: false,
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
