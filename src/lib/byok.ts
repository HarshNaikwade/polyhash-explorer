/**
 * Bring-your-own-key storage. Keys live only in this browser's localStorage
 * and are forwarded per-request to the edge function, which uses them instead
 * of the shared key (and skips shared quota tracking). Never sent anywhere else.
 */

const PREFIX = "byok_key_";

export function getByokKey(providerId: string): string | null {
  try {
    const v = localStorage.getItem(PREFIX + providerId);
    return v && v.trim() ? v.trim() : null;
  } catch {
    return null;
  }
}

export function setByokKey(providerId: string, key: string) {
  try {
    localStorage.setItem(PREFIX + providerId, key.trim());
  } catch { /* ignore */ }
}

export function clearByokKey(providerId: string) {
  try {
    localStorage.removeItem(PREFIX + providerId);
  } catch { /* ignore */ }
}
