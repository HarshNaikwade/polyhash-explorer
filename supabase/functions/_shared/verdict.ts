/**
 * Aggregate cached per-provider results into a single verdict. The feed only
 * ever exposes this derived verdict + which providers voted — never raw
 * upstream payloads (keeps us inside provider redistribution terms).
 */

export type ProviderVote = "malicious" | "suspicious" | "clean" | "trusted";

export interface SourceVote {
  provider: string;
  vote: ProviderVote;
  detail: string;
}

export interface AggregatedVerdict {
  verdict: "malicious" | "suspicious";
  confidence: number;
  sources: SourceVote[];
}

type CachedResult = Record<string, unknown>;

function num(v: unknown): number | null {
  return typeof v === "number" && Number.isFinite(v) ? v : null;
}

/** Interpret one provider's cached result as a vote, or null for "no signal". */
export function voteFor(providerId: string, r: CachedResult): SourceVote | null {
  switch (providerId) {
    case "virustotal": {
      const mal = num(r.malicious) ?? 0;
      const sus = num(r.suspicious) ?? 0;
      const engines = num(r.total_engines) ?? 0;
      if (mal >= 3) return { provider: providerId, vote: "malicious", detail: `${mal} engines flagged malicious` };
      if (mal >= 1 || sus >= 2) return { provider: providerId, vote: "suspicious", detail: `${mal} malicious / ${sus} suspicious engine flags` };
      if (engines > 0) return { provider: providerId, vote: "clean", detail: `0/${engines} detections` };
      return null;
    }
    case "abuseipdb": {
      const score = num(r.abuse_confidence_score);
      if (score === null) return null;
      if (score >= 80) return { provider: providerId, vote: "malicious", detail: `abuse confidence ${score}%` };
      if (score >= 25) return { provider: providerId, vote: "suspicious", detail: `abuse confidence ${score}%` };
      return { provider: providerId, vote: "clean", detail: `abuse confidence ${score}%` };
    }
    case "otx": {
      // OTX pulses are community-curated and noisy: corroborating signal only.
      const pulses = num(r.pulse_count) ?? 0;
      if (pulses >= 3) return { provider: providerId, vote: "suspicious", detail: `${pulses} OTX pulses` };
      return null;
    }
    case "malwarebazaar":
      // Presence in the MalwareBazaar corpus is itself a malware verdict.
      if (typeof r.sha256 === "string" && r.sha256) {
        const sig = typeof r.signature === "string" && r.signature ? ` (${r.signature})` : "";
        return { provider: providerId, vote: "malicious", detail: `known malware sample${sig}` };
      }
      return null;
    case "circl":
      // CIRCL hashlookup is an allowlist of known-good software (NSRL et al.)
      if (r.known_good === true) {
        return { provider: providerId, vote: "trusted", detail: "known-good software hash" };
      }
      return null;
    case "urlhaus":
      if (r.listed === true) {
        const threat = typeof r.threat === "string" && r.threat ? ` (${r.threat})` : "";
        return { provider: providerId, vote: "malicious", detail: `listed on URLhaus${threat}` };
      }
      return null;
    case "greynoise": {
      const cls = typeof r.classification === "string" ? r.classification : "unknown";
      if (cls === "malicious") return { provider: providerId, vote: "malicious", detail: "GreyNoise classification: malicious" };
      if (r.riot === true || cls === "benign") {
        return { provider: providerId, vote: "trusted", detail: r.riot === true ? "known benign service (RIOT)" : "GreyNoise classification: benign" };
      }
      return null;
    }
    default:
      // internetdb and future providers: context, not a verdict signal
      return null;
  }
}

/**
 * Combine all provider votes for one indicator. Returns null when the
 * indicator does not belong in the intel feed (clean / trusted / no signal).
 */
export function aggregateVerdict(votes: SourceVote[]): AggregatedVerdict | null {
  const malicious = votes.filter((v) => v.vote === "malicious");
  const suspicious = votes.filter((v) => v.vote === "suspicious");
  const trusted = votes.filter((v) => v.vote === "trusted");

  if (malicious.length === 0 && suspicious.length === 0) return null;

  // Allowlisted (CIRCL known-good / GreyNoise RIOT) but flagged elsewhere:
  // downgrade to suspicious rather than dropping the conflict on the floor.
  if (trusted.length > 0) {
    if (malicious.length === 0) return null;
    return {
      verdict: "suspicious",
      confidence: 40,
      sources: [...malicious, ...suspicious, ...trusted],
    };
  }

  if (malicious.length > 0) {
    return {
      verdict: "malicious",
      confidence: Math.min(95, 60 + 15 * (malicious.length - 1) + 5 * suspicious.length),
      sources: [...malicious, ...suspicious],
    };
  }

  return {
    verdict: "suspicious",
    confidence: Math.min(70, 40 + 10 * (suspicious.length - 1)),
    sources: suspicious,
  };
}
