import { serve } from "https://deno.land/std@0.168.0/http/server.ts";
import { handleOptions, jsonResponse } from "../_shared/cors.ts";
import { ensureQuotaFresh, syncQuota } from "../_shared/quota.ts";
import { validateIndicator, sanitizeUserKey } from "../_shared/validate.ts";
import { getCachedResult, setCachedResult } from "../_shared/lookup-cache.ts";

const GREYNOISE_BASE = "https://api.greynoise.io/v3/community";

serve(async (req) => {
  const opts = handleOptions(req);
  if (opts) return opts;

  try {
    const { value, userApiKey } = await req.json();
    if (!value || typeof value !== "string") {
      return jsonResponse({ error: "Provide a 'value' string" }, 400);
    }

    // GreyNoise Community works without a key (lower limits), better with one
    const userKey = sanitizeUserKey(userApiKey);
    const apiKey = userKey ?? Deno.env.get("GREYNOISE_API_KEY") ?? null;
    const trackQuota = !userKey;

    const trimmed = value.trim();
    const invalid = validateIndicator("ip", trimmed);
    if (invalid) {
      return jsonResponse({ result: { input: trimmed, error: invalid } });
    }

    const cached = await getCachedResult("greynoise", "ip", trimmed);
    if (cached) {
      return jsonResponse({ result: { ...cached, cached: true } });
    }

    if (trackQuota) {
      const remaining = await ensureQuotaFresh("greynoise");
      if (remaining <= 0) {
        return jsonResponse({ result: { input: trimmed, error: "QUOTA_EXCEEDED" } });
      }
    }

    const res = await fetch(`${GREYNOISE_BASE}/${encodeURIComponent(trimmed)}`, {
      headers: { Accept: "application/json", ...(apiKey ? { key: apiKey } : {}) },
    });
    if (trackQuota) await syncQuota("greynoise", res.headers);

    if (res.status === 429) {
      return jsonResponse({ result: { input: trimmed, error: "QUOTA_EXCEEDED" } });
    }

    // 404 = not observed scanning and not in RIOT — a clean verdict, not an error
    if (res.status === 404) {
      const result = {
        input: trimmed,
        observed: false,
        classification: "unknown",
        noise: false,
        riot: false,
        as_owner: null,
        last_seen: null,
        error: null,
      };
      await setCachedResult("greynoise", "ip", trimmed, result);
      return jsonResponse({ result });
    }

    if (!res.ok) {
      return jsonResponse({ result: { input: trimmed, error: `API error (${res.status})` } });
    }

    const d = await res.json();
    const result = {
      input: trimmed,
      observed: true,
      classification: d.classification ?? "unknown",
      noise: !!d.noise,
      riot: !!d.riot,
      as_owner: d.name ?? null,
      last_seen: d.last_seen ?? null,
      error: null,
    };

    await setCachedResult("greynoise", "ip", trimmed, result);
    return jsonResponse({ result });
  } catch (e) {
    console.error("lookup-greynoise error:", e);
    return jsonResponse({ error: "Internal error" }, 500);
  }
});
