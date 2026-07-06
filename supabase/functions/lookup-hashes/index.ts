import { serve } from "https://deno.land/std@0.168.0/http/server.ts";
import { handleOptions, jsonResponse } from "../_shared/cors.ts";
import { ensureQuotaFresh, syncQuota } from "../_shared/quota.ts";
import { getStats, flattenCategories, vtUrlId, TYPE_LABELS } from "../_shared/vt-parsers.ts";
import { isLookupType, validateIndicator, sanitizeUserKey } from "../_shared/validate.ts";
import { getCachedResult, setCachedResult } from "../_shared/lookup-cache.ts";

const VT_BASE = "https://www.virustotal.com/api/v3";

/**
 * Above this many tracked remaining daily calls, a 429 is assumed to be the
 * per-minute limit (transient, client should back off and retry) rather than
 * the exhausted daily quota.
 */
const DAILY_QUOTA_MARGIN = 5;

async function vtFetch(path: string, apiKey: string, trackQuota: boolean, init?: RequestInit) {
  const res = await fetch(`${VT_BASE}${path}`, {
    ...init,
    headers: { "x-apikey": apiKey, ...(init?.headers ?? {}) },
  });
  // BYOK requests don't consume the shared quota
  if (trackQuota) await syncQuota("virustotal", res.headers);
  return res;
}

serve(async (req) => {
  const opts = handleOptions(req);
  if (opts) return opts;

  try {
    const { type, value, allowSubmit, userApiKey } = await req.json();
    if (!value || typeof value !== "string") {
      return jsonResponse({ error: "Provide a 'value' string" }, 400);
    }

    const userKey = sanitizeUserKey(userApiKey);
    const apiKey = userKey ?? Deno.env.get("VIRUSTOTAL_API_KEY");
    if (!apiKey) {
      return jsonResponse({ error: "VIRUSTOTAL_API_KEY not configured" }, 500);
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

    // Shared cache: a hit costs no provider quota at all
    const cached = await getCachedResult("virustotal", lookupType, trimmed);
    if (cached) {
      return jsonResponse({ result: { ...cached, cached: true } });
    }

    // Pre-flight quota check (skipped for BYOK requests)
    let rateLimitError = "RATE_LIMITED";
    if (trackQuota) {
      const remaining = await ensureQuotaFresh("virustotal");
      if (remaining <= 0) {
        return jsonResponse({ result: { input: trimmed, error: "QUOTA_EXCEEDED" } });
      }
      // A 429 with plenty of tracked daily quota left is the per-minute limit.
      rateLimitError = remaining > DAILY_QUOTA_MARGIN ? "RATE_LIMITED" : "QUOTA_EXCEEDED";
    }

    // ============ URL: special flow (may need to submit for scan first) ============
    if (lookupType === "url") {
      const urlId = vtUrlId(trimmed);
      let reportRes = await vtFetch(`/urls/${urlId}`, apiKey, trackQuota);

      if (reportRes.status === 429) {
        return jsonResponse({ result: { input: trimmed, error: rateLimitError } });
      }

      // Unknown to VT — submit for scan only when the user explicitly opted in,
      // since submitted URLs become publicly visible in VirusTotal's corpus.
      if (reportRes.status === 404) {
        if (allowSubmit !== true) {
          return jsonResponse({
            result: { input: trimmed, error: "URL not found in VirusTotal — enable submission to scan it" },
          });
        }

        const scanRes = await vtFetch("/urls", apiKey, trackQuota, {
          method: "POST",
          headers: { "Content-Type": "application/x-www-form-urlencoded" },
          body: `url=${encodeURIComponent(trimmed)}`,
        });

        if (scanRes.status === 429) {
          return jsonResponse({ result: { input: trimmed, error: rateLimitError } });
        }
        if (!scanRes.ok) {
          return jsonResponse({ result: { input: trimmed, error: `API error (${scanRes.status})` } });
        }

        // Wait briefly for analysis to populate
        await new Promise((r) => setTimeout(r, 4000));
        reportRes = await vtFetch(`/urls/${urlId}`, apiKey, trackQuota);
      }

      if (reportRes.status === 400) {
        return jsonResponse({ result: { input: trimmed, error: "Not a valid url" } });
      }
      if (!reportRes.ok) {
        return jsonResponse({ result: { input: trimmed, error: `API error (${reportRes.status})` } });
      }

      const reportData = await reportRes.json();
      const attrs = reportData.data?.attributes;
      const { mal, sus, totalEngines, detectionRatio } = getStats(attrs);

      const urlResult = {
        input: trimmed,
        malicious: mal,
        suspicious: sus,
        total_engines: totalEngines,
        detection_ratio: detectionRatio,
        categories: flattenCategories(attrs?.categories),
        reputation: attrs?.reputation ?? null,
        error: null,
      };
      await setCachedResult("virustotal", lookupType, trimmed, urlResult);
      return jsonResponse({ result: urlResult });
    }

    // ============ Single GET for hash / ip / domain ============
    const segment = encodeURIComponent(trimmed);
    const path =
      lookupType === "ip" ? `/ip_addresses/${segment}`
      : lookupType === "domain" ? `/domains/${segment}`
      : `/files/${segment}`;

    const res = await vtFetch(path, apiKey, trackQuota);

    if (res.status === 429) {
      return jsonResponse({ result: { input: trimmed, error: rateLimitError } });
    }
    if (res.status === 404) {
      return jsonResponse({ result: { input: trimmed, error: `${typeLabel} not found in VirusTotal` } });
    }
    if (res.status === 400) {
      return jsonResponse({ result: { input: trimmed, error: `Not a valid ${typeLabel.toLowerCase()}` } });
    }
    if (!res.ok) {
      return jsonResponse({ result: { input: trimmed, error: `API error (${res.status})` } });
    }

    const data = await res.json();
    const attrs = data.data?.attributes;
    const { mal, sus, totalEngines, detectionRatio } = getStats(attrs);

    if (lookupType === "ip") {
      const ipResult = {
        input: trimmed,
        malicious: mal,
        suspicious: sus,
        total_engines: totalEngines,
        detection_ratio: detectionRatio,
        country: attrs?.country ?? null,
        as_owner: attrs?.as_owner ?? null,
        error: null,
      };
      await setCachedResult("virustotal", lookupType, trimmed, ipResult);
      return jsonResponse({ result: ipResult });
    }

    if (lookupType === "domain") {
      const domainResult = {
        input: trimmed,
        malicious: mal,
        suspicious: sus,
        total_engines: totalEngines,
        detection_ratio: detectionRatio,
        categories: flattenCategories(attrs?.categories),
        reputation: attrs?.reputation ?? null,
        error: null,
      };
      await setCachedResult("virustotal", lookupType, trimmed, domainResult);
      return jsonResponse({ result: domainResult });
    }

    // hash
    const fileName =
      attrs?.meaningful_name ??
      (Array.isArray(attrs?.names) && attrs.names.length > 0 ? attrs.names[0] : null) ??
      null;

    const hashResult = {
      input: trimmed,
      md5: attrs?.md5 ?? null,
      sha1: attrs?.sha1 ?? null,
      sha256: attrs?.sha256 ?? null,
      file_name: fileName,
      malicious: mal,
      suspicious: sus,
      total_engines: totalEngines,
      detection_ratio: detectionRatio,
      error: null,
    };
    await setCachedResult("virustotal", lookupType, trimmed, hashResult);
    return jsonResponse({ result: hashResult });
  } catch (e) {
    console.error("lookup-hashes error:", e);
    return jsonResponse({ error: "Internal error" }, 500);
  }
});
