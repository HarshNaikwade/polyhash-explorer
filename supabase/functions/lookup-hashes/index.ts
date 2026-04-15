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

// Input validation patterns
const HASH_RE = /^[a-fA-F0-9]{32,64}$/;
const IPV4_RE = /^(\d{1,3}\.){3}\d{1,3}$/;
const IPV6_RE = /^[0-9a-fA-F:]+$/;
const DOMAIN_RE = /^[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?)*\.[a-zA-Z]{2,}$/;

function validateInput(value: string, type: string): string | null {
  switch (type) {
    case "hash":
      return HASH_RE.test(value) ? null : "Invalid hash format (expected MD5, SHA-1, or SHA-256)";
    case "ip":
      return (IPV4_RE.test(value) || IPV6_RE.test(value)) ? null : "Invalid IP address format";
    case "domain":
      return (DOMAIN_RE.test(value) && value.length <= 253) ? null : "Invalid domain format";
    case "url":
      try { new URL(value); return null; } catch { return "Invalid URL format"; }
    default:
      return HASH_RE.test(value) ? null : "Invalid input format";
  }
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

  if (!validateApiKey(req)) {
    return jsonResponse({ error: "Unauthorized" }, 401);
  }

  const apiKey = Deno.env.get("VIRUSTOTAL_API_KEY");
  if (!apiKey) {
    console.error("[lookup-hashes] VIRUSTOTAL_API_KEY not configured");
    return jsonResponse({ error: "Internal server error" }, 500);
  }

  try {
    const { type, value } = await req.json();

    if (!value || typeof value !== "string") {
      return jsonResponse({ error: "Provide a 'value' string" }, 400);
    }

    const trimmed = value.trim();
    const lookupType = type ?? "hash";

    // Validate input format before any external call
    const validationError = validateInput(trimmed, lookupType);
    if (validationError) {
      return jsonResponse({ error: validationError }, 400);
    }

    const currentRemaining = await ensureQuotaFresh("virustotal");
    if (currentRemaining <= 0) {
      return jsonResponse({ result: { input: trimmed, error: "QUOTA_EXCEEDED" } });
    }

    let url: string;

    switch (lookupType) {
      case "ip":
        url = `https://www.virustotal.com/api/v3/ip_addresses/${encodeURIComponent(trimmed)}`;
        break;
      case "url": {
        const scanRes = await fetch("https://www.virustotal.com/api/v3/urls", {
          method: "POST",
          headers: {
            "x-apikey": apiKey,
            "Content-Type": "application/x-www-form-urlencoded",
          },
          body: `url=${encodeURIComponent(trimmed)}`,
        });

        if (scanRes.headers.get("X-RateLimit-Remaining")) {
          await updateQuota("virustotal", scanRes.headers);
        } else {
          await decrementQuota("virustotal");
        }

        if (scanRes.status === 429) {
          return jsonResponse({ result: { input: trimmed, error: "QUOTA_EXCEEDED" } });
        }
        if (!scanRes.ok) {
          console.error("[lookup-hashes] URL scan API error:", scanRes.status);
          return jsonResponse({ result: { input: trimmed, error: "External API error" } });
        }

        const scanData = await scanRes.json();
        const analysisId = scanData.data?.id;

        if (!analysisId) {
          return jsonResponse({ result: { input: trimmed, error: "Failed to submit URL for scanning" } });
        }

        await new Promise((r) => setTimeout(r, 3000));

        const analysisRes = await fetch(
          `https://www.virustotal.com/api/v3/analyses/${encodeURIComponent(analysisId)}`,
          { headers: { "x-apikey": apiKey } }
        );

        if (analysisRes.headers.get("X-RateLimit-Remaining")) {
          await updateQuota("virustotal", analysisRes.headers);
        } else {
          await decrementQuota("virustotal");
        }

        if (analysisRes.status === 429) {
          return jsonResponse({ result: { input: trimmed, error: "QUOTA_EXCEEDED" } });
        }
        if (!analysisRes.ok) {
          console.error("[lookup-hashes] Analysis API error:", analysisRes.status);
          return jsonResponse({ result: { input: trimmed, error: "External API error" } });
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
        });
      }
      case "domain":
        url = `https://www.virustotal.com/api/v3/domains/${encodeURIComponent(trimmed)}`;
        break;
      default:
        url = `https://www.virustotal.com/api/v3/files/${encodeURIComponent(trimmed)}`;
        break;
    }

    const res = await fetch(url, {
      headers: { "x-apikey": apiKey },
    });

    if (res.headers.get("X-RateLimit-Remaining")) {
      await updateQuota("virustotal", res.headers);
    } else {
      await decrementQuota("virustotal");
    }

    if (res.status === 429) {
      return jsonResponse({ result: { input: trimmed, error: "QUOTA_EXCEEDED" } });
    }

    const typeLabels: Record<string, string> = { ip: "IP", hash: "Hash", domain: "Domain", url: "URL" };

    if (res.status === 404) {
      return jsonResponse({ result: { input: trimmed, error: `${typeLabels[lookupType] ?? "Item"} not found in VirusTotal` } });
    }
    if (res.status === 400) {
      return jsonResponse({ result: { input: trimmed, error: `Not a valid ${(typeLabels[lookupType] ?? "input").toLowerCase()}` } });
    }
    if (!res.ok) {
      console.error("[lookup-hashes] API error:", res.status);
      return jsonResponse({ result: { input: trimmed, error: "External API error" } });
    }

    const data = await res.json();
    const attrs = data.data?.attributes;
    const { mal, sus, totalEngines, detectionRatio } = getStats(attrs);

    if (lookupType === "ip") {
      return jsonResponse({
        result: {
          input: trimmed, malicious: mal, suspicious: sus,
          total_engines: totalEngines, detection_ratio: detectionRatio,
          country: attrs?.country ?? null, as_owner: attrs?.as_owner ?? null,
          network: attrs?.network ?? null, error: null,
        },
      });
    }

    if (lookupType === "domain") {
      return jsonResponse({
        result: {
          input: trimmed, malicious: mal, suspicious: sus,
          total_engines: totalEngines, detection_ratio: detectionRatio,
          categories: flattenCategories(attrs?.categories),
          reputation: attrs?.reputation ?? null, error: null,
        },
      });
    }

    const fileName =
      attrs?.meaningful_name ??
      (Array.isArray(attrs?.names) && attrs.names.length > 0 ? attrs.names[0] : null) ??
      null;

    return jsonResponse({
      result: {
        input: trimmed, md5: attrs?.md5 ?? null, sha1: attrs?.sha1 ?? null,
        sha256: attrs?.sha256 ?? null, file_name: fileName,
        malicious: mal, suspicious: sus, total_engines: totalEngines,
        detection_ratio: detectionRatio, error: null,
      },
    });
  } catch (e) {
    console.error("[lookup-hashes] Unhandled error:", e);
    return jsonResponse({ error: "Internal server error" }, 500);
  }
});
