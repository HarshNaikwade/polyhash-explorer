/** Server-side indicator validation. Never let raw user input reach a provider URL. */

export const MAX_VALUE_LENGTH = 2048;

export const LOOKUP_TYPES = ["hash", "ip", "url", "domain"] as const;
export type LookupType = (typeof LOOKUP_TYPES)[number];

export function isLookupType(t: unknown): t is LookupType {
  return typeof t === "string" && (LOOKUP_TYPES as readonly string[]).includes(t);
}

/** MD5 (32), SHA-1 (40), or SHA-256 (64) hex digest. */
export function isValidHash(v: string): boolean {
  return /^(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})$/.test(v);
}

export function isValidIp(v: string): boolean {
  // IPv4: four octets, each 0-255
  const v4 = v.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (v4) return v4.slice(1).every((o) => Number(o) <= 255 && String(Number(o)) === o.replace(/^0+(?=\d)/, ""));
  // IPv6: delegate syntax checking to the URL parser
  if (v.includes(":") && /^[0-9a-fA-F:.]+$/.test(v)) {
    try {
      new URL(`http://[${v}]`);
      return true;
    } catch {
      return false;
    }
  }
  return false;
}

export function isValidDomain(v: string): boolean {
  return /^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$/.test(v);
}

export function isValidUrl(v: string): boolean {
  try {
    const u = new URL(v);
    return u.protocol === "http:" || u.protocol === "https:";
  } catch {
    return false;
  }
}

/** Sanitize an optional user-supplied API key (BYOK). Printable ASCII, sane length, or null. */
export function sanitizeUserKey(k: unknown): string | null {
  return typeof k === "string" && /^[\x21-\x7e]{8,128}$/.test(k) ? k : null;
}

/** Returns a user-facing error message, or null if the value is a valid indicator of the given type. */
export function validateIndicator(type: LookupType, value: string): string | null {
  if (value.length === 0 || value.length > MAX_VALUE_LENGTH) {
    return `Not a valid ${type === "ip" ? "IP" : type}`;
  }
  switch (type) {
    case "hash":
      return isValidHash(value) ? null : "Not a valid hash";
    case "ip":
      return isValidIp(value) ? null : "Not a valid IP";
    case "domain":
      return isValidDomain(value) ? null : "Not a valid domain";
    case "url":
      return isValidUrl(value) ? null : "Not a valid url";
  }
}
