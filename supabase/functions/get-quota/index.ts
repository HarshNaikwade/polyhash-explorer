import { serve } from "https://deno.land/std@0.168.0/http/server.ts";
import { createClient } from "https://esm.sh/@supabase/supabase-js@2.49.1";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers":
    "authorization, x-client-info, apikey, content-type, x-supabase-client-platform, x-supabase-client-platform-version, x-supabase-client-runtime, x-supabase-client-runtime-version",
  "Access-Control-Allow-Methods": "POST, GET, OPTIONS",
};

const DAILY_LIMITS: Record<string, number> = {
  virustotal: 500,
  abuseipdb: 1000,
};

function jsonResponse(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...corsHeaders, "Content-Type": "application/json" },
  });
}

function validateApiKey(req: Request): boolean {
  const apikey = req.headers.get("apikey");
  const anonKey = Deno.env.get("SUPABASE_ANON_KEY");
  return !!apikey && !!anonKey && apikey === anonKey;
}

/** Check if updated_at belongs to a previous UTC day */
function needsReset(updatedAt: string): boolean {
  const todayUTC = new Date().toISOString().split("T")[0];
  const storedDate = new Date(updatedAt).toISOString().split("T")[0];
  return storedDate !== todayUTC;
}

serve(async (req) => {
  if (req.method === "OPTIONS") {
    return new Response("ok", { headers: corsHeaders });
  }

  if (!validateApiKey(req)) {
    return jsonResponse({ error: "Unauthorized" }, 401);
  }

  try {
    const db = createClient(
      Deno.env.get("SUPABASE_URL")!,
      Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!
    );

    const url = new URL(req.url);
    const providerId = url.searchParams.get("provider");

    let query = db.from("api_quotas").select("provider_id, rate_limit, remaining, reset_epoch, updated_at");
    if (providerId) {
      query = query.eq("provider_id", providerId);
    }

    const { data, error } = await query;

    if (error) {
      console.error("[get-quota] DB error:", error.message);
      return jsonResponse({ error: "Internal server error" }, 500);
    }

    const results = await Promise.all(
      (data ?? []).map(async (row) => {
        if (needsReset(row.updated_at)) {
          const freshRemaining = DAILY_LIMITS[row.provider_id] ?? row.rate_limit;
          await db.from("api_quotas").update({
            remaining: freshRemaining,
            reset_epoch: 0,
            updated_at: new Date().toISOString(),
          }).eq("provider_id", row.provider_id);

          return {
            provider_id: row.provider_id,
            rate_limit: row.rate_limit,
            remaining: freshRemaining,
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
    console.error("[get-quota] Unhandled error:", e);
    return jsonResponse({ error: "Internal server error" }, 500);
  }
});
