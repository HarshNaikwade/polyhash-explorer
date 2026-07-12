/**
 * Read-only TAXII 2.1 server exposing the derived intel feed as one collection.
 * Consumable by Microsoft Sentinel's TAXII connector, Splunk ES, QRadar,
 * OpenCTI, MISP, etc.
 *
 *   Discovery:  GET /functions/v1/taxii/taxii2/
 *   API root:   GET /functions/v1/taxii/api/
 *   Collections GET /functions/v1/taxii/api/collections/
 *   Objects:    GET /functions/v1/taxii/api/collections/{id}/objects/
 *                   ?added_after=<ISO>&limit=<n>&next=<cursor>
 *   Manifest:   GET /functions/v1/taxii/api/collections/{id}/manifest/
 *
 * Auth: HTTP Basic (API key in the password field, username ignored) — the
 * form TAXII clients expect — or x-api-key / Bearer.
 */

import { corsHeaders, handleOptions } from "../_shared/cors.ts";
import { authenticateApiKey } from "../_shared/api-auth.ts";
import { syncIntelFromCache, queryIntel } from "../_shared/intel.ts";
import type { IntelQuery } from "../_shared/intel.ts";
import {
  buildIndicatorSdo,
  COLLECTION_ID,
  STIX_MEDIA_TYPE,
  TAXII_MEDIA_TYPE,
} from "../_shared/stix.ts";

const DEFAULT_LIMIT = 100;
const MAX_LIMIT = 500;

function taxiiJson(body: unknown, status = 200, extraHeaders: Record<string, string> = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...corsHeaders, "Content-Type": TAXII_MEDIA_TYPE, ...extraHeaders },
  });
}

function taxiiError(title: string, status: number) {
  return taxiiJson({ title, http_status: String(status) }, status, {
    ...(status === 401 ? { "WWW-Authenticate": 'Basic realm="taxii"' } : {}),
  });
}

const COLLECTION = {
  id: COLLECTION_ID,
  title: "PolyHash Explorer — aggregated IOC verdicts",
  description:
    "Malicious and suspicious indicators (hashes, IPs, URLs, domains) with verdicts aggregated across multiple threat-intel providers.",
  can_read: true,
  can_write: false,
  media_types: [STIX_MEDIA_TYPE],
};

Deno.serve(async (req) => {
  const opts = handleOptions(req);
  if (opts) return opts;
  if (req.method !== "GET") return taxiiError("Method not allowed", 405);

  const client = await authenticateApiKey(req);
  if (client instanceof Response) {
    return taxiiError(client.status === 429 ? "Rate limit exceeded" : "Unauthorized", client.status);
  }

  try {
    const url = new URL(req.url);
    const segs = url.pathname.split("/").filter(Boolean);
    const fnIdx = segs.indexOf("taxii");
    const parts = fnIdx >= 0 ? segs.slice(fnIdx + 1) : segs;

    const host = req.headers.get("x-forwarded-host") ?? req.headers.get("host") ?? url.host;
    const apiRoot = `https://${host}/functions/v1/taxii/api/`;

    // ---- Discovery: /taxii2/ (also served at the function root) ----
    if (parts.length === 0 || (parts.length === 1 && parts[0] === "taxii2")) {
      return taxiiJson({
        title: "PolyHash Explorer TAXII 2.1",
        description: "Aggregated multi-provider IOC verdicts.",
        default: apiRoot,
        api_roots: [apiRoot],
      });
    }

    if (parts[0] !== "api") return taxiiError("Not found", 404);

    // ---- API root: /api/ ----
    if (parts.length === 1) {
      return taxiiJson({
        title: "PolyHash Explorer intel",
        versions: [TAXII_MEDIA_TYPE],
        max_content_length: 10_485_760,
      });
    }

    if (parts[1] !== "collections") return taxiiError("Not found", 404);

    // ---- Collections list: /api/collections/ ----
    if (parts.length === 2) {
      return taxiiJson({ collections: [COLLECTION] });
    }

    if (parts[2] !== COLLECTION_ID) return taxiiError("Collection not found", 404);

    // ---- Single collection: /api/collections/{id}/ ----
    if (parts.length === 3) {
      return taxiiJson(COLLECTION);
    }

    const resource = parts[3];
    if (resource !== "objects" && resource !== "manifest") return taxiiError("Not found", 404);

    const addedAfter = url.searchParams.get("added_after") ?? undefined;
    if (addedAfter && Number.isNaN(Date.parse(addedAfter))) {
      return taxiiError("'added_after' must be an ISO 8601 timestamp", 400);
    }
    const limit = Math.min(MAX_LIMIT, Math.max(1, Number(url.searchParams.get("limit")) || DEFAULT_LIMIT));
    const offset = Math.max(0, Number(url.searchParams.get("next")) || 0);

    await syncIntelFromCache();

    const query: IntelQuery = { addedAfter, limit, offset };
    // ---- Single object: /api/collections/{id}/objects/{object-id}/ ----
    if (resource === "objects" && parts.length >= 5) {
      query.stixId = parts[4];
      query.offset = 0;
    }
    const typeMatch = url.searchParams.get("match[type]");
    if (typeMatch && !typeMatch.split(",").includes("indicator")) {
      return taxiiJson({ more: false, objects: [] });
    }
    const idMatch = url.searchParams.get("match[id]");
    if (idMatch) query.stixId = idMatch;

    const rows = await queryIntel(query);
    const more = rows.length > limit;
    const page = rows.slice(0, limit);

    if (query.stixId && page.length === 0) return taxiiError("Object not found", 404);

    const dateHeaders =
      page.length > 0
        ? {
            "X-TAXII-Date-Added-First": new Date(page[0].first_seen).toISOString(),
            "X-TAXII-Date-Added-Last": new Date(page[page.length - 1].first_seen).toISOString(),
          }
        : {};

    if (resource === "manifest") {
      return taxiiJson(
        {
          more,
          ...(more ? { next: String(offset + limit) } : {}),
          objects: page.map((r) => ({
            id: r.stix_id,
            date_added: new Date(r.first_seen).toISOString(),
            version: new Date(r.modified_at).toISOString(),
            media_type: STIX_MEDIA_TYPE,
          })),
        },
        200,
        dateHeaders
      );
    }

    return taxiiJson(
      {
        more,
        ...(more ? { next: String(offset + limit) } : {}),
        objects: await Promise.all(page.map(buildIndicatorSdo)),
      },
      200,
      dateHeaders
    );
  } catch (e) {
    console.error("taxii error:", e);
    return taxiiError("Internal error", 500);
  }
});
