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
    if (error) return jsonResponse({ error: error.message }, 500);

    const results = await Promise.all(
      (data ?? []).map(async (row) => {
        if (needsReset(row.updated_at)) {
          const fresh = DAILY_LIMITS[row.provider_id] ?? row.rate_limit;
          await db.from("api_quotas").update({
            remaining: fresh,
            reset_epoch: 0,
            updated_at: new Date().toISOString(),
          }).eq("provider_id", row.provider_id);

          return {
            provider_id: row.provider_id,
            rate_limit: row.rate_limit,
            remaining: fresh,
            reset_epoch: 0,
          };
        }
        return {
          provider_id: row.provider_id,
          rate_limit: row.rate_limit,
          remaining: row.remaining,
          reset_epoch: row.reset_epoch,
        };
      })
    );

    return jsonResponse({ quotas: results });
  } catch (e) {
    return jsonResponse({ error: String(e) }, 500);
  }
});
