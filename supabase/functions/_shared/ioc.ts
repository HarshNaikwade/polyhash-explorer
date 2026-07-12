/**
 * IOC normalization for the machine API: refang, defang, classify, and
 * free-text extraction. The refang/private-IP logic mirrors
 * src/lookup/indicator-utils.ts (edge functions cannot import from src/).
 */

import { isValidHash, isValidIp, isValidDomain, isValidUrl } from "./validate.ts";
import type { LookupType } from "./validate.ts";

/** Refang a defanged indicator: hxxp:// → http://, 1.2.3[.]4 → 1.2.3.4, etc. */
export function refang(s: string): string {
  return s
    .replace(/\[(\.)\]|\((\.)\)|\{(\.)\}/g, ".")
    .replace(/\[dot\]|\(dot\)/gi, ".")
    .replace(/hxxp(s?)/gi, (_m, s1) => `http${s1.toLowerCase()}`)
    .replace(/\[:\/\/\]/g, "://")
    .replace(/\[:\]/g, ":")
    .replace(/\[@\]|\[at\]|\(at\)/gi, "@");
}

/** Defang a clean indicator for safe sharing in reports/chat. */
export function defang(value: string, type: LookupType): string {
  switch (type) {
    case "hash":
      return value;
    case "ip":
      return value.replace(/\./g, "[.]").replace(/:/g, "[:]");
    case "domain":
      return value.replace(/\./g, "[.]");
    case "url":
      return value
        .replace(/^http(s?):\/\//i, (_m, s1) => `hxxp${s1}://`)
        .replace(/\./g, "[.]");
  }
}

const PRIVATE_V4_PATTERNS: Array<(o: number[]) => boolean> = [
  (o) => o[0] === 0,
  (o) => o[0] === 10,
  (o) => o[0] === 100 && o[1] >= 64 && o[1] <= 127,
  (o) => o[0] === 127,
  (o) => o[0] === 169 && o[1] === 254,
  (o) => o[0] === 172 && o[1] >= 16 && o[1] <= 31,
  (o) => o[0] === 192 && o[1] === 0 && o[2] === 0,
  (o) => o[0] === 192 && o[1] === 0 && o[2] === 2,
  (o) => o[0] === 192 && o[1] === 168,
  (o) => o[0] === 198 && (o[1] === 18 || o[1] === 19),
  (o) => o[0] === 198 && o[1] === 51 && o[2] === 100,
  (o) => o[0] === 203 && o[1] === 0 && o[2] === 113,
  (o) => o[0] >= 224,
];

export function isPrivateOrReservedIp(v: string): boolean {
  const m = v.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (m) {
    const octets = m.slice(1).map(Number);
    if (octets.some((o) => o > 255)) return false;
    return PRIVATE_V4_PATTERNS.some((test) => test(octets));
  }
  const lower = v.toLowerCase();
  if (lower === "::1" || lower === "::") return true;
  if (lower.startsWith("fe80:")) return true;
  if (lower.startsWith("fc") || lower.startsWith("fd")) return true;
  return false;
}

/** Classify a single already-refanged token as one of the four IOC types. */
export function classifyIoc(value: string): LookupType | null {
  if (isValidHash(value)) return "hash";
  if (isValidIp(value)) return "ip";
  if (isValidUrl(value)) return "url";
  if (isValidDomain(value)) return "domain";
  return null;
}

/**
 * Canonical form for lookups/dedup: hashes and domains lowercased, URLs
 * normalized through the URL parser (lowercases scheme+host, keeps path case).
 */
export function normalizeIoc(value: string, type: LookupType): string {
  switch (type) {
    case "hash":
      return value.toLowerCase();
    case "domain":
      return value.toLowerCase();
    case "ip":
      return value;
    case "url":
      try {
        return new URL(value).href;
      } catch {
        return value;
      }
  }
}

/**
 * File extensions that the domain regex would otherwise misread as TLDs when
 * extracting from free text ("report.docx" is not a domain).
 */
const FILE_EXT_TLDS = new Set([
  "exe", "dll", "sys", "bin", "iso", "img", "msi", "apk", "jar", "lnk",
  "doc", "docx", "xls", "xlsx", "ppt", "pptx", "pdf", "rtf", "txt", "log", "csv",
  "zip", "rar", "gz", "bz2", "tmp", "dat", "ini", "cfg", "yml", "yaml", "json", "xml",
  "html", "htm", "css", "ps1", "bat", "cmd", "vbs", "hta", "scr",
]);

const URL_RE = /\bhttps?:\/\/[^\s<>"'`\\)\]}|,;]+/gi;
// Boundary assertions reject continuations of a longer dotted run (1.2.3.4.5)
// but tolerate sentence punctuation right after the address ("…and 1.2.3.4.").
const IPV4_RE = /(?<!\d)(?<!\d\.)(?:\d{1,3}\.){3}\d{1,3}(?!\.?\d)/g;
const HASH_RE = /\b(?:[a-fA-F0-9]{64}|[a-fA-F0-9]{40}|[a-fA-F0-9]{32})\b/g;
const DOMAIN_RE = /\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}\b/g;

export interface ExtractedIoc {
  value: string;
  type: LookupType;
}

/** Extract IOC candidates from arbitrary free text (already refanged). */
export function extractIocs(text: string): ExtractedIoc[] {
  const found: ExtractedIoc[] = [];
  const seen = new Set<string>();
  const add = (raw: string, type: LookupType) => {
    const value = normalizeIoc(raw, type);
    const k = `${type}:${value}`;
    if (!seen.has(k)) {
      seen.add(k);
      found.push({ value, type });
    }
  };

  const urls = text.match(URL_RE) ?? [];
  for (const raw of urls) {
    // Trim trailing punctuation that sentence context glues onto URLs
    const cleaned = raw.replace(/[.,;:!?]+$/, "");
    if (isValidUrl(cleaned)) add(cleaned, "url");
  }
  // Blank out captured URLs so their hosts/paths don't re-match as domains/IPs
  const remaining = text.replace(URL_RE, " ");

  for (const raw of remaining.match(HASH_RE) ?? []) add(raw, "hash");
  for (const raw of remaining.match(IPV4_RE) ?? []) {
    if (isValidIp(raw)) add(raw, "ip");
  }
  for (const raw of remaining.match(DOMAIN_RE) ?? []) {
    const tld = raw.slice(raw.lastIndexOf(".") + 1).toLowerCase();
    if (FILE_EXT_TLDS.has(tld)) continue;
    if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(raw)) continue; // already handled as IP
    if (isValidDomain(raw)) add(raw, "domain");
  }

  return found;
}
