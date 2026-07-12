/**
 * POST /functions/v1/api-enrich — single-IOC enrichment for SOAR/SIEM playbooks.
 *
 * Body: { "value": "1.2.3[.]4", "type"?: "ip", "providers"?: ["virustotal"], "allowSubmit"?: false }
 * Refangs + classifies the indicator, fans out to every applicable provider
 * (through the existing lookup functions, so shared cache + quotas apply),
 * and returns per-provider results plus the aggregated verdict.
 */

import { handleOptions, jsonResponse } from "../_shared/cors.ts";
import { authenticateApiKey } from "../_shared/api-auth.ts";
import { isLookupType, validateIndicator } from "../_shared/validate.ts";
import type { LookupType } from "../_shared/validate.ts";
import { refang, classifyIoc, normalizeIoc, isPrivateOrReservedIp } from "../_shared/ioc.ts";
import { voteFor, aggregateVerdict } from "../_shared/verdict.ts";
import type { SourceVote } from "../_shared/verdict.ts";
import { syncIntelFromCache } from "../_shared/intel.ts";

/** Server-side mirror of src/api/providers.ts (edge functions can't import src/). */
const PROVIDERS: Array<{ id: string; fn: string; types: LookupType[] }> = [
  { id: "virustotal", fn: "lookup-hashes", types: ["hash", "ip", "url", "domain"] },
  { id: "abuseipdb", fn: "lookup-abuseipdb", types: ["ip"] },
  { id: "otx", fn: "lookup-otx", types: ["hash", "ip", "url", "domain"] },
  { id: "malwarebazaar", fn: "lookup-malwarebazaar", types: ["hash"] },
  { id: "circl", fn: "lookup-circl", types: ["hash"] },
  { id: "urlhaus", fn: "lookup-urlhaus", types: ["url", "domain"] },
  { id: "greynoise", fn: "lookup-greynoise", types: ["ip"] },
  { id: "internetdb", fn: "lookup-internetdb", types: ["ip"] },
];

const PROVIDER_TIMEOUT_MS = 30_000;

async function callProvider(
  fn: string,
  body: Record<string, unknown>
): Promise<Record<string, unknown>> {
  const url = `${Deno.env.get("SUPABASE_URL")}/functions/v1/${fn}`;
  const anonKey = Deno.env.get("SUPABASE_ANON_KEY") ?? "";
  const res = await fetch(url, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${anonKey}`,
      apikey: anonKey,
    },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(PROVIDER_TIMEOUT_MS),
  });
  if (!res.ok) return { error: `provider function error (${res.status})` };
  const data = await res.json();
  return (data?.result ?? { error: "empty response" }) as Record<string, unknown>;
}

Deno.serve(async (req) => {
  const opts = handleOptions(req);
  if (opts) return opts;
  if (req.method !== "POST") return jsonResponse({ error: "Use POST" }, 405);

  const client = await authenticateApiKey(req);
  if (client instanceof Response) return client;

  try {
    const body = await req.json().catch(() => null);
    const value = typeof body?.value === "string" ? body.value.trim() : "";
    if (!value) return jsonResponse({ error: "Provide a 'value' string" }, 400);

    const refanged = refang(value);
    const type: LookupType | null = isLookupType(body?.type) ? body.type : classifyIoc(refanged);
    if (!type) {
      return jsonResponse({ error: "Could not classify indicator as hash, IP, URL, or domain" }, 400);
    }
    const indicator = normalizeIoc(refanged, type);
    const invalid = validateIndicator(type, indicator);
    if (invalid) return jsonResponse({ error: invalid }, 400);

    if (type === "ip" && isPrivateOrReservedIp(indicator)) {
      return jsonResponse({
        indicator,
        type,
        private: true,
        verdict: "unknown",
        note: "Private/reserved address — external threat intel not queried",
        providers: {},
      });
    }

    const requested: string[] | null = Array.isArray(body?.providers) ? body.providers : null;
    const applicable = PROVIDERS.filter(
      (p) => p.types.includes(type) && (!requested || requested.includes(p.id))
    );
    if (applicable.length === 0) {
      return jsonResponse({ error: `No providers available for type '${type}'` }, 400);
    }

    const settled = await Promise.allSettled(
      applicable.map((p) =>
        callProvider(p.fn, {
          type,
          value: indicator,
          ...(p.id === "virustotal" && type === "url" ? { allowSubmit: body?.allowSubmit === true } : {}),
        })
      )
    );

    const providerResults: Record<string, Record<string, unknown>> = {};
    const votes: SourceVote[] = [];
    settled.forEach((s, i) => {
      const p = applicable[i];
      const result = s.status === "fulfilled" ? s.value : { error: String(s.reason).slice(0, 200) };
      providerResults[p.id] = result;
      if (!result.error) {
        const vote = voteFor(p.id, result);
        if (vote) votes.push(vote);
      }
    });
    votes.sort((a, b) => a.provider.localeCompare(b.provider));
    const agg = aggregateVerdict(votes);

    // Keep the TAXII/STIX feed current without delaying this response
    const sync = syncIntelFromCache().catch((e) => console.error("intel sync failed:", e));
    // deno-lint-ignore no-explicit-any
    const runtime = (globalThis as any).EdgeRuntime;
    if (runtime?.waitUntil) runtime.waitUntil(sync);
    else await sync;

    return jsonResponse({
      indicator,
      type,
      verdict: agg?.verdict ?? "unknown",
      confidence: agg?.confidence ?? null,
      sources: agg?.sources ?? votes,
      providers: providerResults,
    });
  } catch (e) {
    console.error("api-enrich error:", e);
    return jsonResponse({ error: "Internal error" }, 500);
  }
});
