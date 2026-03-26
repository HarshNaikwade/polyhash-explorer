// Provider configuration for modular threat intelligence lookups

export type LookupType = "hash" | "ip" | "url" | "domain";

export interface ProviderConfig {
  id: string;
  name: string;
  types: LookupType[];
  edgeFunction: string;
}

export const PROVIDERS: ProviderConfig[] = [
  {
    id: "virustotal",
    name: "VirusTotal",
    types: ["hash", "ip", "url", "domain"],
    edgeFunction: "lookup-hashes",
  },
  {
    id: "abuseipdb",
    name: "AbuseIPDB",
    types: ["ip"],
    edgeFunction: "lookup-abuseipdb",
  },
];

export function getProvidersForType(type: LookupType): ProviderConfig[] {
  return PROVIDERS.filter((p) => p.types.includes(type));
}

export function getProvider(id: string): ProviderConfig | undefined {
  return PROVIDERS.find((p) => p.id === id);
}
