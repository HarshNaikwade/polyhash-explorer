import { serve } from "https://deno.land/std@0.168.0/http/server.ts";
import { handleOptions, jsonResponse } from "../_shared/cors.ts";
import { validateIndicator } from "../_shared/validate.ts";
import { getCachedResult, setCachedResult } from "../_shared/lookup-cache.ts";

/**
 * Shodan InternetDB — keyless, free exposure lookup: open ports, known CVEs,
 * tags, and hostnames per IP. 404 means Shodan has no data for the IP.
 */
const INTERNETDB_BASE = "https://internetdb.shodan.io";

serve(async (req) => {
  const opts = handleOptions(req);
  if (opts) return opts;

  try {
    const { value } = await req.json();
    if (!value || typeof value !== "string") {
      return jsonResponse({ error: "Provide a 'value' string" }, 400);
    }

    const trimmed = value.trim();
    const invalid = validateIndicator("ip", trimmed);
    if (invalid) {
      return jsonResponse({ result: { input: trimmed, error: invalid } });
    }

    const cached = await getCachedResult("internetdb", "ip", trimmed);
    if (cached) {
      return jsonResponse({ result: { ...cached, cached: true } });
    }

    const res = await fetch(`${INTERNETDB_BASE}/${encodeURIComponent(trimmed)}`, {
      headers: { Accept: "application/json" },
    });

    if (res.status === 404) {
      const result = {
        input: trimmed,
        exposed: false,
        ports: null,
        vulns: 0,
        tags: null,
        hostnames: null,
        error: null,
      };
      await setCachedResult("internetdb", "ip", trimmed, result);
      return jsonResponse({ result });
    }

    if (res.status === 429) {
      return jsonResponse({ result: { input: trimmed, error: "QUOTA_EXCEEDED" } });
    }
    if (!res.ok) {
      return jsonResponse({ result: { input: trimmed, error: `API error (${res.status})` } });
    }

    const d = await res.json();
    const result = {
      input: trimmed,
      exposed: true,
      ports: Array.isArray(d.ports) && d.ports.length > 0 ? d.ports.join(", ") : null,
      vulns: Array.isArray(d.vulns) ? d.vulns.length : 0,
      tags: Array.isArray(d.tags) && d.tags.length > 0 ? d.tags.join(", ") : null,
      hostnames: Array.isArray(d.hostnames) && d.hostnames.length > 0 ? d.hostnames.join(", ") : null,
      error: null,
    };

    await setCachedResult("internetdb", "ip", trimmed, result);
    return jsonResponse({ result });
  } catch (e) {
    console.error("lookup-internetdb error:", e);
    return jsonResponse({ error: "Internal error" }, 500);
  }
});
