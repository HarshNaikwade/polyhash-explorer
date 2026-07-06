import { serve } from "https://deno.land/std@0.168.0/http/server.ts";
import { handleOptions, jsonResponse } from "../_shared/cors.ts";
import { ensureQuotaFresh, syncQuota } from "../_shared/quota.ts";
import { validateIndicator, sanitizeUserKey } from "../_shared/validate.ts";
import { getCachedResult, setCachedResult } from "../_shared/lookup-cache.ts";

const URLHAUS_BASE = "https://urlhaus-api.abuse.ch/v1";

serve(async (req) => {
  const opts = handleOptions(req);
  if (opts) return opts;

  try {
    const { type, value, userApiKey } = await req.json();
    if (!value || typeof value !== "string") {
      return jsonResponse({ error: "Provide a 'value' string" }, 400);
    }

    const lookupType = type === "domain" ? "domain" : "url";

    // MalwareBazaar and URLhaus share one abuse.ch Auth-Key
    const userKey = sanitizeUserKey(userApiKey);
    const apiKey = userKey ?? Deno.env.get("ABUSECH_API_KEY");
    if (!apiKey) {
      return jsonResponse({ error: "ABUSECH_API_KEY not configured" }, 500);
    }
    const trackQuota = !userKey;

    const trimmed = value.trim();
    const invalid = validateIndicator(lookupType, trimmed);
    if (invalid) {
      return jsonResponse({ result: { input: trimmed, error: invalid } });
    }

    const cached = await getCachedResult("urlhaus", lookupType, trimmed);
    if (cached) {
      return jsonResponse({ result: { ...cached, cached: true } });
    }

    if (trackQuota) {
      const remaining = await ensureQuotaFresh("urlhaus");
      if (remaining <= 0) {
        return jsonResponse({ result: { input: trimmed, error: "QUOTA_EXCEEDED" } });
      }
    }

    const endpoint = lookupType === "url" ? `${URLHAUS_BASE}/url/` : `${URLHAUS_BASE}/host/`;
    const param = lookupType === "url" ? "url" : "host";
    const res = await fetch(endpoint, {
      method: "POST",
      headers: {
        "Auth-Key": apiKey,
        "Content-Type": "application/x-www-form-urlencoded",
      },
      body: `${param}=${encodeURIComponent(trimmed)}`,
    });
    if (trackQuota) await syncQuota("urlhaus", res.headers);

    if (res.status === 429) {
      return jsonResponse({ result: { input: trimmed, error: "QUOTA_EXCEEDED" } });
    }
    if (!res.ok) {
      return jsonResponse({ result: { input: trimmed, error: `API error (${res.status})` } });
    }

    const data = await res.json();
    const status = data.query_status;

    if (status === "invalid_url" || status === "invalid_host") {
      return jsonResponse({
        result: { input: trimmed, error: `Not a valid ${lookupType === "url" ? "url" : "domain"}` },
      });
    }

    // "no_results" means URLhaus has no record — that is a clean verdict, not an error
    if (status === "no_results") {
      const result =
        lookupType === "url"
          ? { input: trimmed, listed: false, threat: null, url_status: null, categories: null, error: null }
          : { input: trimmed, listed: false, url_count: 0, categories: null, error: null };
      await setCachedResult("urlhaus", lookupType, trimmed, result);
      return jsonResponse({ result });
    }

    if (status !== "ok") {
      return jsonResponse({ result: { input: trimmed, error: `API error (${status})` } });
    }

    let result: Record<string, unknown>;
    if (lookupType === "url") {
      result = {
        input: trimmed,
        listed: true,
        threat: data.threat ?? null,
        url_status: data.url_status ?? null,
        categories: Array.isArray(data.tags) && data.tags.length > 0 ? data.tags.join(", ") : null,
        error: null,
      };
    } else {
      const blacklists = data.blacklists ?? {};
      const flagged = Object.entries(blacklists)
        .filter(([, v]) => typeof v === "string" && v !== "not listed" && v !== "unknown")
        .map(([k]) => k)
        .join(", ");
      result = {
        input: trimmed,
        listed: true,
        url_count: Number(data.url_count ?? 0),
        categories: flagged || null,
        error: null,
      };
    }

    await setCachedResult("urlhaus", lookupType, trimmed, result);
    return jsonResponse({ result });
  } catch (e) {
    console.error("lookup-urlhaus error:", e);
    return jsonResponse({ error: "Internal error" }, 500);
  }
});
