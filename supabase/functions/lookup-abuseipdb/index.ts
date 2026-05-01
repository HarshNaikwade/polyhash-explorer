import { serve } from "https://deno.land/std@0.168.0/http/server.ts";
import { handleOptions, jsonResponse } from "../_shared/cors.ts";
import { ensureQuotaFresh, syncQuota } from "../_shared/quota.ts";

serve(async (req) => {
  const opts = handleOptions(req);
  if (opts) return opts;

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

    const remaining = await ensureQuotaFresh("abuseipdb");
    if (remaining <= 0) {
      return jsonResponse({ result: { input: trimmed, error: "QUOTA_EXCEEDED" } });
    }

    const url = `https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(trimmed)}&maxAgeInDays=90&verbose`;
    const res = await fetch(url, {
      headers: { Key: apiKey, Accept: "application/json" },
    });
    await syncQuota("abuseipdb", res.headers);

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
        country: d?.countryCode ?? null,
        as_owner: d?.isp ?? null,
        error: null,
      },
    });
  } catch (e) {
    return jsonResponse({ error: String(e) }, 500);
  }
});
