import { serve } from "https://deno.land/std@0.168.0/http/server.ts";
import { handleOptions, jsonResponse } from "../_shared/cors.ts";
import { getSupabaseAdmin, needsReset, DAILY_LIMITS } from "../_shared/quota.ts";

serve(async (req) => {
  const opts = handleOptions(req);
  if (opts) return opts;

  try {
    const db = getSupabaseAdmin();
    const url = new URL(req.url);
    const providerId = url.searchParams.get("provider");

    let query = db.from("api_quotas").select("provider_id, rate_limit, remaining, reset_epoch, updated_at");
    if (providerId) query = query.eq("provider_id", providerId);

    const { data, error } = await query;
    if (error) {
      console.error("get-quota query error:", error.message);
      return jsonResponse({ error: "Internal error" }, 500);
    }

    // Read-only: report the fresh daily limit when a new UTC day has begun,
    // but leave the actual reset write to the lookup functions.
    const results = (data ?? []).map((row) =>
      needsReset(row.updated_at)
        ? {
            provider_id: row.provider_id,
            rate_limit: row.rate_limit,
            remaining: DAILY_LIMITS[row.provider_id] ?? row.rate_limit,
            reset_epoch: 0,
          }
        : {
            provider_id: row.provider_id,
            rate_limit: row.rate_limit,
            remaining: row.remaining,
            reset_epoch: row.reset_epoch,
          }
    );

    return jsonResponse({ quotas: results });
  } catch (e) {
    console.error("get-quota error:", e);
    return jsonResponse({ error: "Internal error" }, 500);
  }
});
