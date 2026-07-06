/** Indicator normalization helpers: refanging defanged IOCs, private-IP detection. */

/**
 * Refang a defanged indicator the way SOC analysts paste them:
 * hxxp:// → http://, 1.2.3[.]4 → 1.2.3.4, example[dot]com → example.com, etc.
 * Safe on already-clean values (hashes, plain IPs) — the patterns can't occur there.
 */
export function refang(s: string): string {
  return s
    .replace(/\[(\.)\]|\((\.)\)|\{(\.)\}/g, ".")
    .replace(/\[dot\]|\(dot\)/gi, ".")
    .replace(/hxxp(s?)/gi, (_m, s1) => `http${s1.toLowerCase()}`)
    .replace(/\[:\/\/\]/g, "://")
    .replace(/\[:\]/g, ":")
    .replace(/\[@\]|\[at\]|\(at\)/gi, "@");
}

const PRIVATE_V4_PATTERNS: Array<(o: number[]) => boolean> = [
  (o) => o[0] === 0,                                   // 0.0.0.0/8
  (o) => o[0] === 10,                                  // 10.0.0.0/8
  (o) => o[0] === 100 && o[1] >= 64 && o[1] <= 127,    // 100.64.0.0/10 (CGNAT)
  (o) => o[0] === 127,                                 // loopback
  (o) => o[0] === 169 && o[1] === 254,                 // link-local
  (o) => o[0] === 172 && o[1] >= 16 && o[1] <= 31,     // 172.16.0.0/12
  (o) => o[0] === 192 && o[1] === 0 && o[2] === 0,     // 192.0.0.0/24
  (o) => o[0] === 192 && o[1] === 0 && o[2] === 2,     // TEST-NET-1
  (o) => o[0] === 192 && o[1] === 168,                 // 192.168.0.0/16
  (o) => o[0] === 198 && (o[1] === 18 || o[1] === 19), // benchmarking
  (o) => o[0] === 198 && o[1] === 51 && o[2] === 100,  // TEST-NET-2
  (o) => o[0] === 203 && o[1] === 0 && o[2] === 113,   // TEST-NET-3
  (o) => o[0] >= 224,                                  // multicast + reserved + broadcast
];

/** True for RFC1918/loopback/link-local/CGNAT/test/multicast addresses — no point querying threat intel. */
export function isPrivateOrReservedIp(v: string): boolean {
  const m = v.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (m) {
    const octets = m.slice(1).map(Number);
    if (octets.some((o) => o > 255)) return false; // not a valid IP at all — let the server reject it
    return PRIVATE_V4_PATTERNS.some((test) => test(octets));
  }
  const lower = v.toLowerCase();
  if (lower === "::1" || lower === "::") return true;               // loopback / unspecified
  if (lower.startsWith("fe80:")) return true;                       // link-local
  if (lower.startsWith("fc") || lower.startsWith("fd")) return true; // unique local fc00::/7
  return false;
}
