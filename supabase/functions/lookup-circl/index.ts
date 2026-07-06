import { serve } from "https://deno.land/std@0.168.0/http/server.ts";
import { handleOptions, jsonResponse } from "../_shared/cors.ts";
import { validateIndicator } from "../_shared/validate.ts";
import { getCachedResult, setCachedResult } from "../_shared/lookup-cache.ts";

/**
 * CIRCL hashlookup — known-GOOD hash database (NSRL and friends).
 * Keyless and free: no quota tracking needed. A hit means the file is a
 * known legitimate artifact; "not found" simply means unknown, not malicious.
 */
const CIRCL_BASE = "https://hashlookup.circl.lu/lookup";

serve(async (req) => {
  const opts = handleOptions(req);
  if (opts) return opts;

  try {
    const { value } = await req.json();
    if (!value || typeof value !== "string") {
      return jsonResponse({ error: "Provide a 'value' string" }, 400);
    }

    const trimmed = value.trim();
    const invalid = validateIndicator("hash", trimmed);
    if (invalid) {
      return jsonResponse({ result: { input: trimmed, error: invalid } });
    }

    const cached = await getCachedResult("circl", "hash", trimmed);
    if (cached) {
      return jsonResponse({ result: { ...cached, cached: true } });
    }

    const kind = trimmed.length === 32 ? "md5" : trimmed.length === 40 ? "sha1" : "sha256";
    const res = await fetch(`${CIRCL_BASE}/${kind}/${encodeURIComponent(trimmed.toLowerCase())}`, {
      headers: { Accept: "application/json" },
    });

    if (res.status === 404) {
      const result = {
        input: trimmed,
        known_good: false,
        file_name: null,
        source: null,
        trust: null,
        error: null,
      };
      await setCachedResult("circl", "hash", trimmed, result);
      return jsonResponse({ result });
    }

    if (!res.ok) {
      return jsonResponse({ result: { input: trimmed, error: `API error (${res.status})` } });
    }

    const d = await res.json();
    const result = {
      input: trimmed,
      known_good: true,
      file_name: d.FileName ?? null,
      source: d.source ?? null,
      trust: d["hashlookup:trust"] ?? null,
      error: null,
    };

    await setCachedResult("circl", "hash", trimmed, result);
    return jsonResponse({ result });
  } catch (e) {
    console.error("lookup-circl error:", e);
    return jsonResponse({ error: "Internal error" }, 500);
  }
});
