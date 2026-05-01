/** Helpers for parsing VirusTotal `attributes` payloads. */

export interface DetectionStats {
  mal: number;
  sus: number;
  totalEngines: number | null;
  detectionRatio: string | null;
}

export function getStats(attrs: any): DetectionStats {
  const stats = attrs?.last_analysis_stats;
  const mal = stats?.malicious ?? 0;
  const sus = stats?.suspicious ?? 0;
  const totalEngines = stats
    ? Object.values(stats).reduce((a: number, b: any) => a + (Number(b) || 0), 0)
    : null;
  const detectionRatio = totalEngines !== null ? `${mal + sus}/${totalEngines}` : null;
  return { mal, sus, totalEngines, detectionRatio };
}

export function flattenCategories(cats: unknown): string | null {
  if (!cats || typeof cats !== "object") return null;
  const vals = Object.values(cats as Record<string, unknown>).filter(Boolean);
  const unique = [...new Set(vals as string[])];
  return unique.length > 0 ? unique.join(", ") : null;
}

/** Compute VT's canonical base64url URL ID (no padding). */
export function vtUrlId(rawUrl: string): string {
  const bytes = new TextEncoder().encode(rawUrl);
  const b64 = btoa(String.fromCharCode(...bytes));
  return b64.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export const TYPE_LABELS: Record<string, string> = {
  ip: "IP",
  hash: "Hash",
  domain: "Domain",
  url: "URL",
};
