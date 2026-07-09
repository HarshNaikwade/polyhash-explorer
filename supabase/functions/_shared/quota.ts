import { createClient, SupabaseClient } from "https://esm.sh/@supabase/supabase-js@2.49.1";

export const DAILY_LIMITS: Record<string, number> = {
  virustotal: 500,
  abuseipdb: 1000,
  otx: 10000,
  malwarebazaar: 1000,
  urlhaus: 1000,
  greynoise: 50,
};

export function getSupabaseAdmin(): SupabaseClient {
  return createClient(
    Deno.env.get("SUPABASE_URL")!,
    Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!
  );
}

/** True if the stored UTC date is older than today UTC. */
export function needsReset(updatedAt: string): boolean {
  const todayUTC = new Date().toISOString().split("T")[0];
  const storedDate = new Date(updatedAt).toISOString().split("T")[0];
  return storedDate !== todayUTC;
}

/** Reset quota if a new UTC day has begun, return current remaining. */
export async function ensureQuotaFresh(providerId: string): Promise<number> {
  const db = getSupabaseAdmin();
  const { data } = await db
    .from("api_quotas")
    .select("remaining, updated_at, rate_limit")
    .eq("provider_id", providerId)
    .single();

  if (!data) return 0;

  if (needsReset(data.updated_at)) {
    // DAILY_LIMITS is the source of truth; syncing rate_limit here keeps the
    // DB (and the quota UI) converged with code after a limit change.
    const fresh = DAILY_LIMITS[providerId] ?? data.rate_limit;
    await db.from("api_quotas").update({
      remaining: fresh,
      rate_limit: fresh,
      reset_epoch: 0,
      updated_at: new Date().toISOString(),
    }).eq("provider_id", providerId);
    return fresh;
  }

  return data.remaining;
}

/** Parse a rate-limit header into a sane non-negative integer, or null if absent/garbage. */
function parseHeaderInt(v: string | null): number | null {
  if (!v) return null;
  const n = parseInt(v, 10);
  return Number.isFinite(n) && n >= 0 && n <= 1_000_000 ? n : null;
}

/** Apply X-RateLimit-* headers if present, otherwise decrement by 1. */
export async function syncQuota(providerId: string, headers: Headers) {
  const limit = parseHeaderInt(headers.get("X-RateLimit-Limit"));
  const remaining = parseHeaderInt(headers.get("X-RateLimit-Remaining"));

  const db = getSupabaseAdmin();

  if (remaining !== null || limit !== null) {
    const updates: Record<string, unknown> = { updated_at: new Date().toISOString() };
    if (limit !== null) updates.rate_limit = limit;
    if (remaining !== null) updates.remaining = remaining;
    await db.from("api_quotas").update(updates).eq("provider_id", providerId);
    return;
  }

  // Fallback: atomic decrement (single UPDATE, no read-modify-write race)
  const { error } = await db.rpc("decrement_quota", { p_provider_id: providerId });
  if (!error) return;

  // Migration not applied yet — fall back to the racy read/write path
  const { data } = await db
    .from("api_quotas")
    .select("remaining")
    .eq("provider_id", providerId)
    .single();

  if (!data) return;

  await db.from("api_quotas").update({
    remaining: Math.max(0, data.remaining - 1),
    updated_at: new Date().toISOString(),
  }).eq("provider_id", providerId);
}
