import { serve } from "https://deno.land/std@0.168.0/http/server.ts";
import { createClient } from "https://esm.sh/@supabase/supabase-js@2.49.1";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers":
    "authorization, x-client-info, apikey, content-type, x-supabase-client-platform, x-supabase-client-platform-version, x-supabase-client-runtime, x-supabase-client-runtime-version",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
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

function getSupabaseAdmin() {
  return createClient(
    Deno.env.get("SUPABASE_URL")!,
    Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!
  );
}

function needsReset(updatedAt: string): boolean {
  const todayUTC = new Date().toISOString().split("T")[0];
  const storedDate = new Date(updatedAt).toISOString().split("T")[0];
  return storedDate !== todayUTC;
}

// Validate IPv4 or IPv6 address format
const IPV4_RE = /^(\d{1,3}\.){3}\d{1,3}$/;
const IPV6_RE = /^[0-9a-fA-F:]+$/;
function isValidIP(value: string): boolean {
  return IPV4_RE.test(value) || IPV6_RE.test(value);
}

async function ensureQuotaFresh(providerId: string): Promise<number> {
  const db = getSupabaseAdmin();
  const { data } = await db
    .from("api_quotas")
    .select("remaining, updated_at, rate_limit")
    .eq("provider_id", providerId)
    .single();

  if (!data) return 0;

  if (needsReset(data.updated_at)) {
    const freshRemaining = DAILY_LIMITS[providerId] ?? data.rate_limit;
    await db.from("api_quotas").update({
      remaining: freshRemaining,
      reset_epoch: 0,
      updated_at: new Date().toISOString(),
    }).eq("provider_id", providerId);
    return freshRemaining;
  }

  return data.remaining;
}

async function updateQuota(providerId: string, headers: Headers) {
  const limit = headers.get("X-RateLimit-Limit");
  const remaining = headers.get("X-RateLimit-Remaining");

  if (!remaining && !limit) return;

  const db = getSupabaseAdmin();
  const updates: Record<string, any> = { updated_at: new Date().toISOString() };
  if (limit) updates.rate_limit = parseInt(limit, 10);
  if (remaining) updates.remaining = parseInt(remaining, 10);

  await db.from("api_quotas").update(updates).eq("provider_id", providerId);
}

async function decrementQuota(providerId: string) {
  const db = getSupabaseAdmin();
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

serve(async (req) => {
  if (req.method === "OPTIONS") {
    return new Response("ok", { headers: corsHeaders });
  }

  if (!validateApiKey(req)) {
    return jsonResponse({ error: "Unauthorized" }, 401);
  }

  const apiKey = Deno.env.get("ABUSEIPDB_API_KEY");
  if (!apiKey) {
    console.error("[lookup-abuseipdb] ABUSEIPDB_API_KEY not configured");
    return jsonResponse({ error: "Internal server error" }, 500);
  }

  try {
    const { value } = await req.json();

    if (!value || typeof value !== "string") {
      return jsonResponse({ error: "Provide a 'value' string" }, 400);
    }

    const trimmed = value.trim();

    if (!isValidIP(trimmed)) {
      return jsonResponse({ error: "Invalid IP address format" }, 400);
    }

    const currentRemaining = await ensureQuotaFresh("abuseipdb");
    if (currentRemaining <= 0) {
      return jsonResponse({ result: { input: trimmed, error: "QUOTA_EXCEEDED" } });
    }

    const url = `https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(trimmed)}&maxAgeInDays=90&verbose`;

    const res = await fetch(url, {
      headers: {
        Key: apiKey,
        Accept: "application/json",
      },
    });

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
      console.error("[lookup-abuseipdb] API error:", res.status);
      return jsonResponse({ result: { input: trimmed, error: "External API error" } });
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
    console.error("[lookup-abuseipdb] Unhandled error:", e);
    return jsonResponse({ error: "Internal server error" }, 500);
  }
});
