import { serve } from "https://deno.land/std@0.168.0/http/server.ts";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers":
    "authorization, x-client-info, apikey, content-type, x-supabase-client-platform, x-supabase-client-platform-version, x-supabase-client-runtime, x-supabase-client-runtime-version",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};

function jsonResponse(body: unknown, status = 200, extraHeaders: Record<string, string> = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...corsHeaders, "Content-Type": "application/json", ...extraHeaders },
  });
}

function extractRateLimitHeaders(res: Response): Record<string, string> {
  const headers: Record<string, string> = {};
  const limit = res.headers.get("x-api-message") || res.headers.get("X-RateLimit-Limit");
  const remaining = res.headers.get("X-RateLimit-Remaining");
  const reset = res.headers.get("X-RateLimit-Reset");
  // VT uses x-api-message for daily quota info; also check standard headers
  const dailyLimit = res.headers.get("x-api-message");
  
  // VirusTotal specific headers
  const vtDailyLimit = res.headers.get("X-Api-Message");
  
  if (limit) headers["X-RateLimit-Limit"] = limit;
  if (remaining) headers["X-RateLimit-Remaining"] = remaining;
  if (reset) headers["X-RateLimit-Reset"] = reset;
  return headers;
}

function getStats(attrs: any) {
  const stats = attrs?.last_analysis_stats;
  const mal = stats?.malicious ?? 0;
  const sus = stats?.suspicious ?? 0;
  const totalEngines = stats
    ? Object.values(stats).reduce((a: number, b: any) => a + (Number(b) || 0), 0)
    : null;
  const detectionRatio = totalEngines !== null ? `${mal + sus}/${totalEngines}` : null;
  return { mal, sus, totalEngines, detectionRatio };
}

function flattenCategories(cats: any): string | null {
  if (!cats || typeof cats !== "object") return null;
  const vals = Object.values(cats).filter(Boolean);
  const unique = [...new Set(vals as string[])];
  return unique.length > 0 ? unique.join(", ") : null;
}

serve(async (req) => {
  if (req.method === "OPTIONS") {
    return new Response("ok", { headers: corsHeaders });
  }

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

    // Build URL based on type
    let url: string;
    const method = "GET";
    let body: string | undefined;

    switch (lookupType) {
      case "ip":
        url = `https://www.virustotal.com/api/v3/ip_addresses/${trimmed}`;
        break;
      case "url": {
        // URL lookup requires POST to get scan ID, then GET for results
        const scanRes = await fetch("https://www.virustotal.com/api/v3/urls", {
          method: "POST",
          headers: {
            "x-apikey": apiKey,
            "Content-Type": "application/x-www-form-urlencoded",
          },
          body: `url=${encodeURIComponent(trimmed)}`,
        });

        const scanRateHeaders = extractRateLimitHeaders(scanRes);

        if (scanRes.status === 429) {
          return jsonResponse({ result: { input: trimmed, error: "QUOTA_EXCEEDED" } }, 200, scanRateHeaders);
        }
        if (!scanRes.ok) {
          return jsonResponse({ result: { input: trimmed, error: `API error (${scanRes.status})` } }, 200, scanRateHeaders);
        }

        const scanData = await scanRes.json();
        const analysisId = scanData.data?.id;

        if (!analysisId) {
          return jsonResponse({ result: { input: trimmed, error: "Failed to submit URL for scanning" } }, 200, scanRateHeaders);
        }

        // Wait briefly then fetch analysis
        await new Promise((r) => setTimeout(r, 3000));

        const analysisRes = await fetch(
          `https://www.virustotal.com/api/v3/analyses/${analysisId}`,
          { headers: { "x-apikey": apiKey } }
        );

        const analysisRateHeaders = extractRateLimitHeaders(analysisRes);

        if (analysisRes.status === 429) {
          return jsonResponse({ result: { input: trimmed, error: "QUOTA_EXCEEDED" } }, 200, analysisRateHeaders);
        }
        if (!analysisRes.ok) {
          return jsonResponse({ result: { input: trimmed, error: `API error (${analysisRes.status})` } }, 200, analysisRateHeaders);
        }

        const analysisData = await analysisRes.json();
        const aAttrs = analysisData.data?.attributes;
        const aStats = aAttrs?.stats;
        const aMal = aStats?.malicious ?? 0;
        const aSus = aStats?.suspicious ?? 0;
        const aTotal = aStats
          ? Object.values(aStats).reduce((a: number, b: any) => a + (Number(b) || 0), 0)
          : null;

        return jsonResponse({
          result: {
            input: trimmed,
            malicious: aMal,
            suspicious: aSus,
            total_engines: aTotal,
            detection_ratio: aTotal !== null ? `${aMal + aSus}/${aTotal}` : null,
            categories: null,
            reputation: null,
            error: null,
          },
        }, 200, analysisRateHeaders);
      }
      case "domain":
        url = `https://www.virustotal.com/api/v3/domains/${trimmed}`;
        break;
      default: // hash
        url = `https://www.virustotal.com/api/v3/files/${trimmed}`;
        break;
    }

    const res = await fetch(url, {
      method,
      headers: { "x-apikey": apiKey },
      ...(body ? { body } : {}),
    });

    const rateHeaders = extractRateLimitHeaders(res);

    if (res.status === 429) {
      return jsonResponse({ result: { input: trimmed, error: "QUOTA_EXCEEDED" } }, 200, rateHeaders);
    }

    const typeLabels: Record<string, string> = {
      ip: "IP",
      hash: "Hash",
      domain: "Domain",
      url: "URL",
    };

    if (res.status === 404) {
      return jsonResponse({ result: { input: trimmed, error: `${typeLabels[lookupType] ?? "Item"} not found in VirusTotal` } }, 200, rateHeaders);
    }
    if (res.status === 400) {
      return jsonResponse({ result: { input: trimmed, error: `Not a valid ${(typeLabels[lookupType] ?? "input").toLowerCase()}` } }, 200, rateHeaders);
    }
    if (!res.ok) {
      return jsonResponse({ result: { input: trimmed, error: `API error (${res.status})` } }, 200, rateHeaders);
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
          network: attrs?.network ?? null,
          error: null,
        },
      }, 200, rateHeaders);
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
      }, 200, rateHeaders);
    }

    // Hash lookup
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
    }, 200, rateHeaders);
  } catch (e) {
    return jsonResponse({ error: String(e) }, 500);
  }
});
