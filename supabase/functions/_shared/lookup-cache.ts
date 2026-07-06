/**
 * Shared server-side result cache (Postgres). A lookup any user has paid for
 * serves every subsequent user until the TTL expires — the main lever that
 * stretches free-tier provider quotas.
 */

import { getSupabaseAdmin } from "./quota.ts";

/** Cache TTL per lookup type (hours). File-hash verdicts are far more stable than live infrastructure. */
const TTL_HOURS: Record<string, number> = { hash: 168, ip: 24, url: 24, domain: 24 };

export async function getCachedResult(
  providerId: string,
  lookupType: string,
  indicator: string
): Promise<Record<string, unknown> | null> {
  try {
    const db = getSupabaseAdmin();
    const { data } = await db
      .from("lookup_cache")
      .select("result, fetched_at")
      .eq("provider_id", providerId)
      .eq("lookup_type", lookupType)
      .eq("indicator", indicator)
      .maybeSingle();

    if (!data) return null;
    const ttlMs = (TTL_HOURS[lookupType] ?? 24) * 3_600_000;
    if (Date.now() - new Date(data.fetched_at).getTime() > ttlMs) return null;
    return data.result as Record<string, unknown>;
  } catch {
    return null; // cache failures must never break lookups
  }
}

export async function setCachedResult(
  providerId: string,
  lookupType: string,
  indicator: string,
  result: Record<string, unknown>
) {
  if (result?.error) return; // only successful results are cacheable
  try {
    const db = getSupabaseAdmin();
    await db.from("lookup_cache").upsert({
      provider_id: providerId,
      lookup_type: lookupType,
      indicator,
      result,
      fetched_at: new Date().toISOString(),
    });
  } catch { /* cache failures must never break lookups */ }
}
