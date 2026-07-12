/**
 * GET /functions/v1/api-stix — STIX 2.1 bundle export of the derived intel feed.
 * For push-style ingestion (e.g. Microsoft Sentinel upload-indicators API) or
 * ad-hoc pulls; SIEMs that speak TAXII should use the taxii function instead.
 *
 * Query params:
 *   since=<ISO8601>        only indicators first seen after this instant
 *   types=ip,hash,url,domain
 *   verdict=malicious      exclude suspicious-only indicators
 *   limit=<n> (default 1000, max 5000), offset=<n>
 */

import { corsHeaders, handleOptions, jsonResponse } from "../_shared/cors.ts";
import { authenticateApiKey } from "../_shared/api-auth.ts";
import { syncIntelFromCache, queryIntel } from "../_shared/intel.ts";
import { buildIdentity, buildIndicatorSdo, buildBundle, STIX_MEDIA_TYPE } from "../_shared/stix.ts";
import { LOOKUP_TYPES } from "../_shared/validate.ts";

const DEFAULT_LIMIT = 1000;
const MAX_LIMIT = 5000;

Deno.serve(async (req) => {
  const opts = handleOptions(req);
  if (opts) return opts;
  if (req.method !== "GET") return jsonResponse({ error: "Use GET" }, 405);

  const client = await authenticateApiKey(req);
  if (client instanceof Response) return client;

  try {
    const params = new URL(req.url).searchParams;
    const since = params.get("since") ?? undefined;
    if (since && Number.isNaN(Date.parse(since))) {
      return jsonResponse({ error: "'since' must be an ISO 8601 timestamp" }, 400);
    }
    const types = params.get("types")?.split(",").map((t) => t.trim().toLowerCase())
      .filter((t) => (LOOKUP_TYPES as readonly string[]).includes(t));
    const limit = Math.min(MAX_LIMIT, Math.max(1, Number(params.get("limit")) || DEFAULT_LIMIT));
    const offset = Math.max(0, Number(params.get("offset")) || 0);
    const minVerdict = params.get("verdict") === "malicious" ? "malicious" as const : undefined;

    await syncIntelFromCache();

    const rows = await queryIntel({ addedAfter: since, limit, offset, types, minVerdict });
    const more = rows.length > limit;
    const page = rows.slice(0, limit);

    const objects = [await buildIdentity(), ...(await Promise.all(page.map(buildIndicatorSdo)))];
    const bundle = buildBundle(objects);

    return new Response(JSON.stringify(bundle), {
      status: 200,
      headers: {
        ...corsHeaders,
        "Content-Type": STIX_MEDIA_TYPE,
        "X-PolyHash-Indicator-Count": String(page.length),
        "X-PolyHash-More": String(more),
        ...(more ? { "X-PolyHash-Next-Offset": String(offset + limit) } : {}),
      },
    });
  } catch (e) {
    console.error("api-stix error:", e);
    return jsonResponse({ error: "Internal error" }, 500);
  }
});
