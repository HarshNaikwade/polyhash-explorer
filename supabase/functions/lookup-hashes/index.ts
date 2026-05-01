import { serve } from "https://deno.land/std@0.168.0/http/server.ts";
import { handleOptions, jsonResponse } from "../_shared/cors.ts";
import { ensureQuotaFresh, syncQuota } from "../_shared/quota.ts";
import { getStats, flattenCategories, vtUrlId, TYPE_LABELS } from "../_shared/vt-parsers.ts";

const VT_BASE = "https://www.virustotal.com/api/v3";

async function vtFetch(path: string, apiKey: string, init?: RequestInit) {
  const res = await fetch(`${VT_BASE}${path}`, {
    ...init,
    headers: { "x-apikey": apiKey, ...(init?.headers ?? {}) },
  });
  await syncQuota("virustotal", res.headers);
  return res;
}

serve(async (req) => {
  const opts = handleOptions(req);
  if (opts) return opts;

  const apiKey = Deno.env.get("VIRUSTOTAL_API_KEY");
  if (!apiKey) {
    return jsonResponse({ error: "VIRUSTOTAL_API_KEY not configured" }, 500);
  }

  try {
    const { type, value } = await req.json();
    if (!value || typeof value !== "string") {
      return jsonResponse({ error: "Provide a 'value' string" }, 400);
    }

    const trimmed = value.trim();
    const lookupType = type ?? "hash";
    const typeLabel = TYPE_LABELS[lookupType] ?? "Item";

    // Pre-flight quota check
    const remaining = await ensureQuotaFresh("virustotal");
    if (remaining <= 0) {
      return jsonResponse({ result: { input: trimmed, error: "QUOTA_EXCEEDED" } });
    }

    // ============ URL: special flow (may need to submit for scan first) ============
    if (lookupType === "url") {
      const urlId = vtUrlId(trimmed);
      let reportRes = await vtFetch(`/urls/${urlId}`, apiKey);

      if (reportRes.status === 429) {
        return jsonResponse({ result: { input: trimmed, error: "QUOTA_EXCEEDED" } });
      }

      // Unknown to VT — submit for scan, then re-fetch
      if (reportRes.status === 404) {
        const scanRes = await vtFetch("/urls", apiKey, {
          method: "POST",
          headers: { "Content-Type": "application/x-www-form-urlencoded" },
          body: `url=${encodeURIComponent(trimmed)}`,
        });

        if (scanRes.status === 429) {
          return jsonResponse({ result: { input: trimmed, error: "QUOTA_EXCEEDED" } });
        }
        if (!scanRes.ok) {
          return jsonResponse({ result: { input: trimmed, error: `API error (${scanRes.status})` } });
        }

        // Wait briefly for analysis to populate
        await new Promise((r) => setTimeout(r, 4000));
        reportRes = await vtFetch(`/urls/${urlId}`, apiKey);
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

      return jsonResponse({
        result: {
          input: trimmed,
          malicious: mal,
          suspicious: sus,
          total_engines: totalEngines,
          detection_ratio: detectionRatio,
          categories: flattenCategories(attrs?.categories),
          reputation: attrs?.reputation ?? null,
          error: null,
        },
      });
    }

    // ============ Single GET for hash / ip / domain ============
    const path =
      lookupType === "ip" ? `/ip_addresses/${trimmed}`
      : lookupType === "domain" ? `/domains/${trimmed}`
      : `/files/${trimmed}`;

    const res = await vtFetch(path, apiKey);

    if (res.status === 429) {
      return jsonResponse({ result: { input: trimmed, error: "QUOTA_EXCEEDED" } });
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
      return jsonResponse({
        result: {
          input: trimmed,
          malicious: mal,
          suspicious: sus,
          total_engines: totalEngines,
          detection_ratio: detectionRatio,
          country: attrs?.country ?? null,
          as_owner: attrs?.as_owner ?? null,
          error: null,
        },
      });
    }

    if (lookupType === "domain") {
      return jsonResponse({
        result: {
          input: trimmed,
          malicious: mal,
          suspicious: sus,
          total_engines: totalEngines,
          detection_ratio: detectionRatio,
          categories: flattenCategories(attrs?.categories),
          reputation: attrs?.reputation ?? null,
          error: null,
        },
      });
    }

    // hash
    const fileName =
      attrs?.meaningful_name ??
      (Array.isArray(attrs?.names) && attrs.names.length > 0 ? attrs.names[0] : null) ??
      null;

    return jsonResponse({
      result: {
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
      },
    });
  } catch (e) {
    return jsonResponse({ error: String(e) }, 500);
  }
});
