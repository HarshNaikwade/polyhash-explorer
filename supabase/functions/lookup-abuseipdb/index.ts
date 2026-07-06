import { serve } from "https://deno.land/std@0.168.0/http/server.ts";
import { handleOptions, jsonResponse } from "../_shared/cors.ts";
import { ensureQuotaFresh, syncQuota } from "../_shared/quota.ts";
import { validateIndicator, sanitizeUserKey } from "../_shared/validate.ts";
import { getCachedResult, setCachedResult } from "../_shared/lookup-cache.ts";

serve(async (req) => {
  const opts = handleOptions(req);
  if (opts) return opts;

  try {
    const { value, userApiKey } = await req.json();
    if (!value || typeof value !== "string") {
      return jsonResponse({ error: "Provide a 'value' string" }, 400);
    }

    const userKey = sanitizeUserKey(userApiKey);
    const apiKey = userKey ?? Deno.env.get("ABUSEIPDB_API_KEY");
    if (!apiKey) {
      return jsonResponse({ error: "ABUSEIPDB_API_KEY not configured" }, 500);
    }
    const trackQuota = !userKey;

    const trimmed = value.trim();
    const invalid = validateIndicator("ip", trimmed);
    if (invalid) {
      return jsonResponse({ result: { input: trimmed, error: "Not a valid IP address" } });
    }

    const cached = await getCachedResult("abuseipdb", "ip", trimmed);
    if (cached) {
      return jsonResponse({ result: { ...cached, cached: true } });
    }

    if (trackQuota) {
      const remaining = await ensureQuotaFresh("abuseipdb");
      if (remaining <= 0) {
        return jsonResponse({ result: { input: trimmed, error: "QUOTA_EXCEEDED" } });
      }
    }

    const url = `https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(trimmed)}&maxAgeInDays=90&verbose`;
    const res = await fetch(url, {
      headers: { Key: apiKey, Accept: "application/json" },
    });
    if (trackQuota) await syncQuota("abuseipdb", res.headers);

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

    const result = {
      input: trimmed,
      abuse_confidence_score: d?.abuseConfidenceScore ?? null,
      country: d?.countryCode ?? null,
      as_owner: d?.isp ?? null,
      error: null,
    };
    await setCachedResult("abuseipdb", "ip", trimmed, result);
    return jsonResponse({ result });
  } catch (e) {
    console.error("lookup-abuseipdb error:", e);
    return jsonResponse({ error: "Internal error" }, 500);
  }
});
