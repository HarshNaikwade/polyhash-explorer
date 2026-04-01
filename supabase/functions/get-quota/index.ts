import { serve } from "https://deno.land/std@0.168.0/http/server.ts";
import { createClient } from "https://esm.sh/@supabase/supabase-js@2.49.1";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers":
    "authorization, x-client-info, apikey, content-type, x-supabase-client-platform, x-supabase-client-platform-version, x-supabase-client-runtime, x-supabase-client-runtime-version",
  "Access-Control-Allow-Methods": "POST, GET, OPTIONS",
};

function jsonResponse(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...corsHeaders, "Content-Type": "application/json" },
  });
}

serve(async (req) => {
  if (req.method === "OPTIONS") {
    return new Response("ok", { headers: corsHeaders });
  }

  try {
    const db = createClient(
      Deno.env.get("SUPABASE_URL")!,
      Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!
    );

    // Check if a specific provider was requested
    const url = new URL(req.url);
    const providerId = url.searchParams.get("provider");

    let query = db.from("api_quotas").select("provider_id, rate_limit, remaining, reset_epoch");
    if (providerId) {
      query = query.eq("provider_id", providerId);
    }

    const { data, error } = await query;

    if (error) {
      return jsonResponse({ error: error.message }, 500);
    }

    // Auto-reset expired quotas
    const now = Math.floor(Date.now() / 1000);
    const defaults: Record<string, number> = { virustotal: 500, abuseipdb: 1000 };

    const results = (data ?? []).map((row) => {
      if (row.reset_epoch > 0 && row.reset_epoch < now) {
        // Reset expired quota in DB (fire and forget)
        db.from("api_quotas").update({
          remaining: defaults[row.provider_id] ?? 0,
          reset_epoch: 0,
          updated_at: new Date().toISOString(),
        }).eq("provider_id", row.provider_id).then(() => {});

        return {
          ...row,
          remaining: defaults[row.provider_id] ?? 0,
          reset_epoch: 0,
        };
      }
      return row;
    });

    return jsonResponse({ quotas: results });
  } catch (e) {
    return jsonResponse({ error: String(e) }, 500);
  }
});
