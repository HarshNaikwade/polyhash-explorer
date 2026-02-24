import { serve } from "https://deno.land/std@0.168.0/http/server.ts";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers":
    "authorization, x-client-info, apikey, content-type, x-supabase-client-platform, x-supabase-client-platform-version, x-supabase-client-runtime, x-supabase-client-runtime-version",
};

interface HashResult {
  input_hash: string;
  md5: string | null;
  sha1: string | null;
  sha256: string | null;
  malicious: number | null;
  suspicious: number | null;
  total_engines: number | null;
  detection_ratio: string | null;
  error: string | null;
}

// VT free tier: 4 requests/min, 500 requests/day
const RATE_LIMIT_DELAY_MS = 16000; // ~4 req/min safety margin

async function lookupHash(
  hash: string,
  apiKey: string
): Promise<HashResult> {
  const trimmed = hash.trim();
  const emptyResult: HashResult = { input_hash: hash, md5: null, sha1: null, sha256: null, malicious: null, suspicious: null, total_engines: null, detection_ratio: null, error: "Empty hash" };
  if (!trimmed) return emptyResult;

  try {
    const res = await fetch(`https://www.virustotal.com/api/v3/files/${trimmed}`, {
      headers: { "x-apikey": apiKey },
    });

    const nullResult = (error: string): HashResult => ({ input_hash: trimmed, md5: null, sha1: null, sha256: null, malicious: null, suspicious: null, total_engines: null, detection_ratio: null, error });

    if (res.status === 429) return nullResult("QUOTA_EXCEEDED");
    if (res.status === 404) return nullResult("Not found in VirusTotal");
    if (!res.ok) {
      const body = await res.text();
      return nullResult(`VT API error ${res.status}: ${body}`);
    }

    const data = await res.json();
    const attrs = data.data?.attributes;
    const stats = attrs?.last_analysis_stats;
    const mal = stats?.malicious ?? 0;
    const sus = stats?.suspicious ?? 0;
    const totalEngines = stats ? Object.values(stats).reduce((a: number, b: any) => a + (Number(b) || 0), 0) : null;
    const detectionRatio = totalEngines !== null ? `${mal + sus}/${totalEngines}` : null;

    return {
      input_hash: trimmed,
      md5: attrs?.md5 ?? null,
      sha1: attrs?.sha1 ?? null,
      sha256: attrs?.sha256 ?? null,
      malicious: mal,
      suspicious: sus,
      total_engines: totalEngines,
      detection_ratio: detectionRatio,
      error: null,
    };
  } catch (e) {
    return nullResult(String(e));
  }
}

serve(async (req) => {
  if (req.method === "OPTIONS") {
    return new Response(null, { headers: corsHeaders });
  }

  const apiKey = Deno.env.get("VIRUSTOTAL_API_KEY");
  if (!apiKey) {
    return new Response(JSON.stringify({ error: "VIRUSTOTAL_API_KEY not configured" }), {
      status: 500,
      headers: { ...corsHeaders, "Content-Type": "application/json" },
    });
  }

  try {
    const { hashes } = await req.json();
    if (!Array.isArray(hashes) || hashes.length === 0) {
      return new Response(JSON.stringify({ error: "Provide an array of hashes" }), {
        status: 400,
        headers: { ...corsHeaders, "Content-Type": "application/json" },
      });
    }

    // Cap at 25 hashes per request to be safe
    const limited = hashes.slice(0, 25);
    const results: HashResult[] = [];
    let quotaExceeded = false;

    for (let i = 0; i < limited.length; i++) {
      if (quotaExceeded) {
        results.push({ input_hash: limited[i].trim(), md5: null, sha1: null, sha256: null, malicious: null, suspicious: null, total_engines: null, detection_ratio: null, error: "QUOTA_EXCEEDED" });
        continue;
      }

      const result = await lookupHash(limited[i], apiKey);

      if (result.error === "QUOTA_EXCEEDED") {
        quotaExceeded = true;
      }

      results.push(result);

      // Rate limit: wait between requests (skip for last one)
      if (i < limited.length - 1 && !quotaExceeded) {
        await new Promise((r) => setTimeout(r, RATE_LIMIT_DELAY_MS));
      }
    }

    return new Response(
      JSON.stringify({ results, quotaExceeded }),
      { status: 200, headers: { ...corsHeaders, "Content-Type": "application/json" } }
    );
  } catch (e) {
    return new Response(JSON.stringify({ error: String(e) }), {
      status: 500,
      headers: { ...corsHeaders, "Content-Type": "application/json" },
    });
  }
});
