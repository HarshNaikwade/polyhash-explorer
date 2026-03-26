import { serve } from "https://deno.land/std@0.168.0/http/server.ts";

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
