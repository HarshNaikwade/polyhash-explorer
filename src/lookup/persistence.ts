/** Persistence of in-flight queue state (resume on reload). */

export interface QueueState<T> {
  completed: string[];
  pending: string[];
  results: Record<string, T>;
  /** Provider id used for this run — restored on resume. */
  providerId?: string;
  /** Extra request-body fields for this run (e.g. allowSubmit) — restored on resume. */
  extras?: Record<string, unknown>;
}

export function loadQueue<T>(storageKey: string): QueueState<T> | null {
  try {
    const raw = localStorage.getItem(storageKey);
    if (!raw) return null;
    return JSON.parse(raw) as QueueState<T>;
  } catch { return null; }
}

export function saveQueue<T>(storageKey: string, state: QueueState<T>) {
  try {
    localStorage.setItem(storageKey, JSON.stringify(state));
  } catch { /* ignore */ }
}

export function clearQueue(storageKey: string) {
  try { localStorage.removeItem(storageKey); } catch { /* ignore */ }
}
