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

/** Ensure quota is fresh (reset if new UTC day), then return current remaining */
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

    // Ensure quota is fresh and check remaining before making API call
    const currentRemaining = await ensureQuotaFresh("virustotal");
    if (currentRemaining <= 0) {
      return jsonResponse({ result: { input: trimmed, error: "QUOTA_EXCEEDED" } });
    }

    let url: string;

    switch (lookupType) {
      case "ip":
        url = `https://www.virustotal.com/api/v3/ip_addresses/${trimmed}`;
        break;
      case "url": {
        // Compute base64url id (no padding) of the URL — this is VT's canonical URL ID
        const urlIdBytes = new TextEncoder().encode(trimmed);
        let b64 = btoa(String.fromCharCode(...urlIdBytes));
        const urlId = b64.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

        // Try to fetch existing report first
        let reportRes = await fetch(
          `https://www.virustotal.com/api/v3/urls/${urlId}`,
          { headers: { "x-apikey": apiKey } }
        );

        if (reportRes.headers.get("X-RateLimit-Remaining")) {
          await updateQuota("virustotal", reportRes.headers);
        } else {
          await decrementQuota("virustotal");
        }

        if (reportRes.status === 429) {
          return jsonResponse({ result: { input: trimmed, error: "QUOTA_EXCEEDED" } });
        }

        // If unknown to VT, submit it for scanning then fetch report
        if (reportRes.status === 404) {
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
            return jsonResponse({ result: { input: trimmed, error: `API error (${scanRes.status})` } });
          }

          // Wait briefly for analysis to populate, then fetch the URL report
          await new Promise((r) => setTimeout(r, 4000));

          reportRes = await fetch(
            `https://www.virustotal.com/api/v3/urls/${urlId}`,
            { headers: { "x-apikey": apiKey } }
          );

          if (reportRes.headers.get("X-RateLimit-Remaining")) {
            await updateQuota("virustotal", reportRes.headers);
          } else {
            await decrementQuota("virustotal");
          }
        }

        if (!reportRes.ok) {
          return jsonResponse({ result: { input: trimmed, error: `API error (${reportRes.status})` } });
        }

        const reportData = await reportRes.json();
        const uAttrs = reportData.data?.attributes;
        const { mal: uMal, sus: uSus, totalEngines: uTotal, detectionRatio: uRatio } = getStats(uAttrs);

        return jsonResponse({
          result: {
            input: trimmed,
            malicious: uMal,
            suspicious: uSus,
            total_engines: uTotal,
            detection_ratio: uRatio,
            categories: flattenCategories(uAttrs?.categories),
            reputation: uAttrs?.reputation ?? null,
            error: null,
          },
        });
      }
      case "domain":
        url = `https://www.virustotal.com/api/v3/domains/${trimmed}`;
        break;
      default:
        url = `https://www.virustotal.com/api/v3/files/${trimmed}`;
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
      return jsonResponse({ result: { input: trimmed, error: `API error (${res.status})` } });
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
    return jsonResponse({ error: String(e) }, 500);
  }
});
