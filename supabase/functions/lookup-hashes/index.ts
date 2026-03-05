import { serve } from "https://deno.land/std@0.168.0/http/server.ts";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers":
    "authorization, x-client-info, apikey, content-type, x-supabase-client-platform, x-supabase-client-platform-version, x-supabase-client-runtime, x-supabase-client-runtime-version",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};

function jsonResponse(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...corsHeaders, "Content-Type": "application/json" },
  });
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
    const lookupType = type === "ip" ? "ip" : "hash";

    const url =
      lookupType === "ip"
        ? `https://www.virustotal.com/api/v3/ip_addresses/${trimmed}`
        : `https://www.virustotal.com/api/v3/files/${trimmed}`;

    const res = await fetch(url, {
      headers: { "x-apikey": apiKey },
    });

    if (res.status === 429) {
      return jsonResponse({ result: { input: trimmed, error: "QUOTA_EXCEEDED" } });
    }
    if (res.status === 404) {
      const label = lookupType === "ip" ? "IP" : "Hash";
      return jsonResponse({ result: { input: trimmed, error: `${label} not found in VirusTotal` } });
    }
    if (res.status === 400) {
      const label = lookupType === "ip" ? "Not a valid IP address" : "Not a valid hash";
      return jsonResponse({ result: { input: trimmed, error: label } });
    }
    if (!res.ok) {
      return jsonResponse({ result: { input: trimmed, error: `API error (${res.status})` } });
    }

    const data = await res.json();
    const attrs = data.data?.attributes;
    const stats = attrs?.last_analysis_stats;
    const mal = stats?.malicious ?? 0;
    const sus = stats?.suspicious ?? 0;
    const totalEngines = stats
      ? Object.values(stats).reduce((a: number, b: any) => a + (Number(b) || 0), 0)
      : null;
    const detectionRatio = totalEngines !== null ? `${mal + sus}/${totalEngines}` : null;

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
      });
    }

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
