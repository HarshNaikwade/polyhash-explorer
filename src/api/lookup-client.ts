import { supabase } from "@/integrations/supabase/client";

/** HTTP statuses that should NOT be retried — they indicate a permanent failure. */
const PERMANENT_ERROR_STATUSES = new Set([400, 404, 422]);

const BASE_RETRY_DELAY_MS = 2_000;
const RETRY_JITTER_MS = 1_000;
export const MAX_RETRIES = 3;

export interface LookupRequest {
  edgeFunction: string;
  type: string;
  value: string;
  signal: AbortSignal;
  /** Extra request-body fields (e.g. allowSubmit for URL scans). */
  extras?: Record<string, unknown>;
}

/** Minimal shape every edge function returns; provider-specific fields ride along. */
export interface LookupResult {
  input: string;
  error?: string | null;
  [key: string]: unknown;
}

interface ErrorWithStatus {
  status?: number;
  context?: { status?: number };
  name?: string;
  message?: string;
}

function isPermanentError(e: ErrorWithStatus): boolean {
  const status = e?.status ?? e?.context?.status;
  return typeof status === "number" && PERMANENT_ERROR_STATUSES.has(status);
}

function isAbort(e: unknown, signal: AbortSignal): boolean {
  return (e as ErrorWithStatus)?.name === "AbortError" || signal.aborted;
}

async function delay(ms: number, signal: AbortSignal): Promise<void> {
  return new Promise((resolve) => {
    const t = setTimeout(resolve, ms);
    signal.addEventListener("abort", () => { clearTimeout(t); resolve(); }, { once: true });
  });
}

/** Invoke an edge function with retry-on-transient-error semantics. */
export async function callLookup(req: LookupRequest, attempt = 0): Promise<LookupResult> {
  if (req.signal.aborted) throw new DOMException("Aborted", "AbortError");

  try {
    const { data, error } = await supabase.functions.invoke(req.edgeFunction, {
      body: { type: req.type, value: req.value, ...req.extras },
    });
    if (req.signal.aborted) throw new DOMException("Aborted", "AbortError");
    if (error) throw error;
    return data?.result ?? { input: req.value, error: "Empty response" };
  } catch (e) {
    if (isAbort(e, req.signal)) throw e;
    const err = e as ErrorWithStatus;
    // Don't retry permanent errors (validation failures, not-found)
    if (isPermanentError(err) || attempt >= MAX_RETRIES) {
      return { input: req.value, error: String(err?.message ?? e) };
    }
    // Exponential backoff with jitter so concurrent workers don't retry in lockstep
    const backoff = BASE_RETRY_DELAY_MS * 2 ** attempt + Math.random() * RETRY_JITTER_MS;
    await delay(backoff, req.signal);
    if (req.signal.aborted) throw new DOMException("Aborted", "AbortError");
    return callLookup(req, attempt + 1);
  }
}
