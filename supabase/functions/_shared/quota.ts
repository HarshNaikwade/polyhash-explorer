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
    const fresh = DAILY_LIMITS[providerId] ?? data.rate_limit;
    await db.from("api_quotas").update({
      remaining: fresh,
      reset_epoch: 0,
      updated_at: new Date().toISOString(),
    }).eq("provider_id", providerId);
    return fresh;
  }

  return data.remaining;
}

/** Apply X-RateLimit-* headers if present, otherwise decrement by 1. */
export async function syncQuota(providerId: string, headers: Headers) {
  const limit = headers.get("X-RateLimit-Limit");
  const remaining = headers.get("X-RateLimit-Remaining");

  const db = getSupabaseAdmin();

  if (remaining || limit) {
    const updates: Record<string, unknown> = { updated_at: new Date().toISOString() };
    if (limit) updates.rate_limit = parseInt(limit, 10);
    if (remaining) updates.remaining = parseInt(remaining, 10);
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
