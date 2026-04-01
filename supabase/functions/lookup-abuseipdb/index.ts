import { serve } from "https://deno.land/std@0.168.0/http/server.ts";
import { createClient } from "https://esm.sh/@supabase/supabase-js@2.49.1";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers":
    "authorization, x-client-info, apikey, content-type, x-supabase-client-platform, x-supabase-client-platform-version, x-supabase-client-runtime, x-supabase-client-runtime-version",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};

function jsonResponse(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...corsHeaders, "Content-Type": "application/json" },
  });
}

function getSupabaseAdmin() {
  return createClient(
    Deno.env.get("SUPABASE_URL")!,
    Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!
  );
}

async function updateQuota(providerId: string, headers: Headers) {
  const limit = headers.get("X-RateLimit-Limit");
  const remaining = headers.get("X-RateLimit-Remaining");
  const reset = headers.get("X-RateLimit-Reset");

  if (!remaining && !limit) return;

  const db = getSupabaseAdmin();
  const updates: Record<string, any> = { updated_at: new Date().toISOString() };
  if (limit) updates.rate_limit = parseInt(limit, 10);
  if (remaining) updates.remaining = parseInt(remaining, 10);
  if (reset) updates.reset_epoch = parseInt(reset, 10);

  await db.from("api_quotas").update(updates).eq("provider_id", providerId);
}

async function decrementQuota(providerId: string) {
  const db = getSupabaseAdmin();
  const { data } = await db
    .from("api_quotas")
    .select("remaining, reset_epoch")
    .eq("provider_id", providerId)
    .single();

  if (!data) return;

  const now = Math.floor(Date.now() / 1000);
  if (data.reset_epoch > 0 && data.reset_epoch < now) {
    const defaults: Record<string, number> = { virustotal: 500, abuseipdb: 1000 };
    await db.from("api_quotas").update({
      remaining: defaults[providerId] ?? 0,
      reset_epoch: 0,
      updated_at: new Date().toISOString(),
    }).eq("provider_id", providerId);
    return;
  }

  await db.from("api_quotas").update({
    remaining: Math.max(0, data.remaining - 1),
    updated_at: new Date().toISOString(),
  }).eq("provider_id", providerId);
}

serve(async (req) => {
  if (req.method === "OPTIONS") {
    return new Response("ok", { headers: corsHeaders });
  }

  const apiKey = Deno.env.get("ABUSEIPDB_API_KEY");
  if (!apiKey) {
    return jsonResponse({ error: "ABUSEIPDB_API_KEY not configured" }, 500);
  }

  try {
    const { value } = await req.json();

    if (!value || typeof value !== "string") {
      return jsonResponse({ error: "Provide a 'value' string" }, 400);
    }

    const trimmed = value.trim();

    const url = `https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(trimmed)}&maxAgeInDays=90&verbose`;

    const res = await fetch(url, {
      headers: {
        Key: apiKey,
        Accept: "application/json",
      },
    });

    // Update quota from response headers
    if (res.headers.get("X-RateLimit-Remaining")) {
      await updateQuota("abuseipdb", res.headers);
    } else {
      await decrementQuota("abuseipdb");
    }

    if (res.status === 429) {
      return jsonResponse({ result: { input: trimmed, error: "QUOTA_EXCEEDED" } });
    }
    if (res.status === 422) {
      return jsonResponse({ result: { input: trimmed, error: "Not a valid IP address" } });
    }
    if (!res.ok) {
      return jsonResponse({ result: { input: trimmed, error: `API error (${res.status})` } });
    }

    const data = await res.json();
    const d = data.data;

    return jsonResponse({
      result: {
        input: trimmed,
        abuse_confidence_score: d?.abuseConfidenceScore ?? null,
        total_reports: d?.totalReports ?? null,
        country: d?.countryCode ?? null,
        isp: d?.isp ?? null,
        domain: d?.domain ?? null,
        last_reported_at: d?.lastReportedAt ?? null,
        error: null,
      },
    });
  } catch (e) {
    return jsonResponse({ error: String(e) }, 500);
  }
});
