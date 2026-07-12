/**
 * API-key authentication for the machine-facing endpoints (sanitize / enrich /
 * STIX / TAXII). Keys are created with `select create_api_key('name')` in SQL;
 * only their SHA-256 hash is stored.
 *
 * Accepted credential locations (any one):
 *   x-api-key: <key>
 *   Authorization: Bearer <key>
 *   Authorization: Basic base64(<anything>:<key>)   ← TAXII clients (Sentinel, etc.)
 */

import { getSupabaseAdmin } from "./quota.ts";
import { jsonResponse } from "./cors.ts";

export interface ApiClient {
  keyId: string;
  name: string;
}

async function sha256Hex(s: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function extractKey(req: Request): string | null {
  const headerKey = req.headers.get("x-api-key");
  if (headerKey) return headerKey.trim();

  const auth = req.headers.get("authorization") ?? "";
  if (auth.startsWith("Bearer ")) {
    const token = auth.slice(7).trim();
    // Supabase's own JWTs also arrive as Bearer tokens; our keys are phx_-prefixed.
    return token.startsWith("phx_") ? token : null;
  }
  if (auth.startsWith("Basic ")) {
    try {
      const decoded = atob(auth.slice(6).trim());
      const colon = decoded.indexOf(":");
      if (colon === -1) return null;
      const password = decoded.slice(colon + 1);
      // Convention: the API key rides in the password field; username is ignored.
      return password.trim() || null;
    } catch {
      return null;
    }
  }
  return null;
}

/**
 * Authenticate + rate-limit a request. Returns the client on success, or a
 * ready-to-send 401/429 Response on failure.
 */
export async function authenticateApiKey(req: Request): Promise<ApiClient | Response> {
  const key = extractKey(req);
  if (!key) {
    return jsonResponse(
      { error: "Missing API key. Send it as 'x-api-key', 'Authorization: Bearer', or Basic-auth password." },
      401
    );
  }

  const db = getSupabaseAdmin();
  const { data } = await db
    .from("api_keys")
    .select("id, name, rate_limit_per_min, revoked")
    .eq("key_hash", await sha256Hex(key))
    .maybeSingle();

  if (!data || data.revoked) {
    return jsonResponse({ error: "Invalid or revoked API key" }, 401);
  }

  const { data: count, error: rateErr } = await db.rpc("bump_api_rate", { p_key_id: data.id });
  // Fail open (auth already passed) but loudly — a broken counter must be visible in logs.
  if (rateErr) console.error("bump_api_rate failed; rate limiting skipped:", rateErr.message);
  if (!rateErr && typeof count === "number" && count > data.rate_limit_per_min) {
    return jsonResponse(
      { error: `Rate limit exceeded (${data.rate_limit_per_min}/min for key '${data.name}')` },
      429
    );
  }

  // Best-effort usage stamp; never blocks the request
  db.from("api_keys")
    .update({ last_used_at: new Date().toISOString() })
    .eq("id", data.id)
    .then(() => {}, () => {});

  return { keyId: data.id, name: data.name };
}
