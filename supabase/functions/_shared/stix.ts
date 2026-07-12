/** STIX 2.1 object builders. Dependency-free; IDs are deterministic UUIDv5 so
 * re-exports of the same indicator always carry the same STIX id. */

/** Project namespace for UUIDv5 derivation (arbitrary but fixed forever). */
const NAMESPACE_UUID = "8c9a1e52-4d2f-4b6e-9d3a-7f5c2e1b0a94";

/** TAXII collection id — referenced by SIEM connector configs; never change. */
export const COLLECTION_ID = "3f6c2a9e-1b4d-4c8a-9f27-6e5d0b8a4c13";

export const STIX_MEDIA_TYPE = "application/stix+json;version=2.1";
export const TAXII_MEDIA_TYPE = "application/taxii+json;version=2.1";

function uuidBytes(uuid: string): Uint8Array {
  const hex = uuid.replace(/-/g, "");
  const out = new Uint8Array(16);
  for (let i = 0; i < 16; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

/** RFC 4122 UUIDv5 (SHA-1, namespaced). */
export async function uuidv5(name: string): Promise<string> {
  const ns = uuidBytes(NAMESPACE_UUID);
  const nameBytes = new TextEncoder().encode(name);
  const input = new Uint8Array(ns.length + nameBytes.length);
  input.set(ns);
  input.set(nameBytes, ns.length);
  const hash = new Uint8Array(await crypto.subtle.digest("SHA-1", input));
  const b = hash.slice(0, 16);
  b[6] = (b[6] & 0x0f) | 0x50; // version 5
  b[8] = (b[8] & 0x3f) | 0x80; // RFC 4122 variant
  const hex = [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

export async function stixIndicatorId(lookupType: string, indicator: string): Promise<string> {
  return `indicator--${await uuidv5(`polyhash:${lookupType}:${indicator}`)}`;
}

let identityId: string | null = null;
export async function getIdentityId(): Promise<string> {
  identityId ??= `identity--${await uuidv5("polyhash:producer")}`;
  return identityId;
}

export async function buildIdentity(): Promise<Record<string, unknown>> {
  const created = "2026-07-12T00:00:00.000Z"; // fixed: identity content never changes
  return {
    type: "identity",
    spec_version: "2.1",
    id: await getIdentityId(),
    created,
    modified: created,
    name: "PolyHash Explorer",
    identity_class: "system",
    description: "Aggregated multi-provider IOC verdicts produced by PolyHash Explorer.",
  };
}

function escapePatternValue(v: string): string {
  return v.replace(/\\/g, "\\\\").replace(/'/g, "\\'");
}

export function stixPattern(lookupType: string, indicator: string): string {
  const v = escapePatternValue(indicator);
  switch (lookupType) {
    case "hash": {
      const algo = indicator.length === 32 ? "MD5" : indicator.length === 40 ? "'SHA-1'" : "'SHA-256'";
      return `[file:hashes.${algo} = '${v}']`;
    }
    case "ip":
      return indicator.includes(":") ? `[ipv6-addr:value = '${v}']` : `[ipv4-addr:value = '${v}']`;
    case "domain":
      return `[domain-name:value = '${v}']`;
    case "url":
      return `[url:value = '${v}']`;
    default:
      throw new Error(`Unknown lookup type: ${lookupType}`);
  }
}

/** Post-last-seen validity window per indicator type (live infra churns; hashes don't). */
const VALID_DAYS: Record<string, number> = { hash: 365, ip: 30, url: 90, domain: 90 };

export interface IntelRow {
  stix_id: string;
  indicator: string;
  lookup_type: string;
  verdict: "malicious" | "suspicious";
  confidence: number;
  sources: Array<{ provider: string; vote: string; detail: string }>;
  first_seen: string;
  last_seen: string;
  modified_at: string;
}

export async function buildIndicatorSdo(row: IntelRow): Promise<Record<string, unknown>> {
  const validDays = VALID_DAYS[row.lookup_type] ?? 90;
  const validUntil = new Date(new Date(row.last_seen).getTime() + validDays * 86_400_000);
  const summary = row.sources.map((s) => `${s.provider}: ${s.detail}`).join("; ");
  return {
    type: "indicator",
    spec_version: "2.1",
    id: row.stix_id,
    created_by_ref: await getIdentityId(),
    created: new Date(row.first_seen).toISOString(),
    modified: new Date(row.modified_at).toISOString(),
    name: `${row.verdict === "malicious" ? "Malicious" : "Suspicious"} ${row.lookup_type}: ${row.indicator}`,
    description: `Aggregated verdict from PolyHash Explorer. Sources — ${summary}`,
    indicator_types: [row.verdict === "malicious" ? "malicious-activity" : "anomalous-activity"],
    pattern: stixPattern(row.lookup_type, row.indicator),
    pattern_type: "stix",
    valid_from: new Date(row.first_seen).toISOString(),
    valid_until: validUntil.toISOString(),
    confidence: row.confidence,
    labels: [row.verdict, ...new Set(row.sources.map((s) => s.provider))],
  };
}

export function buildBundle(objects: Array<Record<string, unknown>>): Record<string, unknown> {
  return { type: "bundle", id: `bundle--${crypto.randomUUID()}`, objects };
}
