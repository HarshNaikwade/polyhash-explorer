import { serve } from "https://deno.land/std@0.168.0/http/server.ts";
import { handleOptions, jsonResponse } from "../_shared/cors.ts";
import { ensureQuotaFresh, syncQuota } from "../_shared/quota.ts";
import { TYPE_LABELS } from "../_shared/vt-parsers.ts";
import { isLookupType, validateIndicator, sanitizeUserKey } from "../_shared/validate.ts";
import { getCachedResult, setCachedResult } from "../_shared/lookup-cache.ts";

const OTX_BASE = "https://otx.alienvault.com/api/v1/indicators";

serve(async (req) => {
  const opts = handleOptions(req);
  if (opts) return opts;

  try {
    const { type, value, userApiKey } = await req.json();
    if (!value || typeof value !== "string") {
      return jsonResponse({ error: "Provide a 'value' string" }, 400);
    }

    const userKey = sanitizeUserKey(userApiKey);
    const apiKey = userKey ?? Deno.env.get("OTX_API_KEY");
    if (!apiKey) {
      return jsonResponse({ error: "OTX_API_KEY not configured" }, 500);
    }
    const trackQuota = !userKey;

    const lookupType = type ?? "hash";
    if (!isLookupType(lookupType)) {
      return jsonResponse({ error: "Invalid 'type'" }, 400);
    }
    const typeLabel = TYPE_LABELS[lookupType] ?? "Item";

    const trimmed = value.trim();
    const invalid = validateIndicator(lookupType, trimmed);
    if (invalid) {
      return jsonResponse({ result: { input: trimmed, error: invalid } });
    }

    const cached = await getCachedResult("otx", lookupType, trimmed);
    if (cached) {
      return jsonResponse({ result: { ...cached, cached: true } });
    }

    if (trackQuota) {
      const remaining = await ensureQuotaFresh("otx");
      if (remaining <= 0) {
        return jsonResponse({ result: { input: trimmed, error: "QUOTA_EXCEEDED" } });
      }
    }

    const seg = encodeURIComponent(trimmed);
    const path =
      lookupType === "hash" ? `/file/${seg}/general`
      : lookupType === "ip" ? (trimmed.includes(":") ? `/IPv6/${seg}/general` : `/IPv4/${seg}/general`)
      : lookupType === "domain" ? `/domain/${seg}/general`
      : `/url/${seg}/general`;

    const res = await fetch(`${OTX_BASE}${path}`, {
      headers: { "X-OTX-API-KEY": apiKey, Accept: "application/json" },
    });
    if (trackQuota) await syncQuota("otx", res.headers);

    if (res.status === 429) {
      return jsonResponse({ result: { input: trimmed, error: "QUOTA_EXCEEDED" } });
    }
    if (res.status === 404) {
      return jsonResponse({ result: { input: trimmed, error: `${typeLabel} not found in OTX` } });
    }
    if (res.status === 400) {
      return jsonResponse({ result: { input: trimmed, error: `Not a valid ${typeLabel.toLowerCase()}` } });
    }
    if (!res.ok) {
      return jsonResponse({ result: { input: trimmed, error: `API error (${res.status})` } });
    }

    const data = await res.json();
    const pulseInfo = data.pulse_info ?? {};
    const pulses: Array<{ name?: string }> = Array.isArray(pulseInfo.pulses) ? pulseInfo.pulses : [];
    const pulseCount: number = pulseInfo.count ?? pulses.length;
    const pulseNames =
      pulses.slice(0, 3).map((p) => p?.name).filter(Boolean).join(", ") || null;

    const result: Record<string, unknown> = {
      input: trimmed,
      pulse_count: pulseCount,
      categories: pulseNames,
      error: null,
    };
    if (lookupType === "ip") {
      result.country = data.country_code ?? null;
      result.as_owner = data.asn ?? null;
    }

    await setCachedResult("otx", lookupType, trimmed, result);
    return jsonResponse({ result });
  } catch (e) {
    console.error("lookup-otx error:", e);
    return jsonResponse({ error: "Internal error" }, 500);
  }
});
