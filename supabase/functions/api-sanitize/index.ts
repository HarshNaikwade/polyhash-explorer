/**
 * POST /functions/v1/api-sanitize — IOC sanitization for external workflows.
 *
 * Body (one of):
 *   { "iocs": ["1.2.3[.]4", "hxxps://evil[.]com/x", ...] }  — strict per-item mode
 *   { "text": "<email body / ticket / report blob>" }        — free-text extraction
 *
 * Returns refanged, validated, type-classified, deduplicated IOCs (each with a
 * `defanged` form for safe sharing) plus a rejected list with reasons. Auth: x-api-key / Bearer / Basic (see api-auth).
 */

import { handleOptions, jsonResponse } from "../_shared/cors.ts";
import { authenticateApiKey } from "../_shared/api-auth.ts";
import { MAX_VALUE_LENGTH } from "../_shared/validate.ts";
import {
  refang,
  defang,
  classifyIoc,
  normalizeIoc,
  extractIocs,
  isPrivateOrReservedIp,
} from "../_shared/ioc.ts";

const MAX_TEXT_CHARS = 262_144;
const MAX_LIST_ITEMS = 5_000;

interface SanitizedIoc {
  value: string;
  type: string;
  defanged: string;
  original?: string;
  private?: boolean;
}

Deno.serve(async (req) => {
  const opts = handleOptions(req);
  if (opts) return opts;
  if (req.method !== "POST") {
    return jsonResponse({ error: "Use POST" }, 405);
  }

  const client = await authenticateApiKey(req);
  if (client instanceof Response) return client;

  try {
    const body = await req.json().catch(() => null);
    if (!body || typeof body !== "object") {
      return jsonResponse({ error: "Provide a JSON body with 'iocs' (array) or 'text' (string)" }, 400);
    }
    const { iocs, text } = body as { iocs?: unknown; text?: unknown };

    const clean: SanitizedIoc[] = [];
    const rejected: Array<{ input: string; reason: string }> = [];
    const seen = new Set<string>();

    const push = (value: string, type: string, original?: string) => {
      const k = `${type}:${value}`;
      if (seen.has(k)) return;
      seen.add(k);
      const item: SanitizedIoc = {
        value,
        type,
        defanged: defang(value, type as Parameters<typeof defang>[1]),
      };
      if (original && original !== value) item.original = original;
      if (type === "ip" && isPrivateOrReservedIp(value)) item.private = true;
      clean.push(item);
    };

    if (Array.isArray(iocs)) {
      if (iocs.length > MAX_LIST_ITEMS) {
        return jsonResponse({ error: `Too many items (max ${MAX_LIST_ITEMS})` }, 400);
      }
      for (const raw of iocs) {
        if (typeof raw !== "string" || raw.trim().length === 0) {
          rejected.push({ input: String(raw).slice(0, 100), reason: "Not a non-empty string" });
          continue;
        }
        const original = raw.trim();
        if (original.length > MAX_VALUE_LENGTH) {
          rejected.push({ input: original.slice(0, 100), reason: `Longer than ${MAX_VALUE_LENGTH} chars` });
          continue;
        }
        const refanged = refang(original);
        const type = classifyIoc(refanged);
        if (!type) {
          rejected.push({ input: original, reason: "Not recognizable as hash, IP, URL, or domain" });
          continue;
        }
        push(normalizeIoc(refanged, type), type, original);
      }
    } else if (typeof text === "string") {
      if (text.length > MAX_TEXT_CHARS) {
        return jsonResponse({ error: `Text too large (max ${MAX_TEXT_CHARS} chars)` }, 400);
      }
      for (const found of extractIocs(refang(text))) {
        push(found.value, found.type);
      }
    } else {
      return jsonResponse({ error: "Provide 'iocs' (array of strings) or 'text' (string)" }, 400);
    }

    return jsonResponse({
      client: client.name,
      count: clean.length,
      iocs: clean,
      rejected,
    });
  } catch (e) {
    console.error("api-sanitize error:", e);
    return jsonResponse({ error: "Internal error" }, 500);
  }
});
