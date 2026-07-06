/**
 * Exports results to CSV with two spreadsheet safety measures:
 * - ratio fields (e.g. 1/76) are forced to text so Excel doesn't read them as dates
 * - cells starting with =, +, -, @, tab, or CR are prefixed with ' to neutralize
 *   formula injection (values like VirusTotal file names are attacker-controlled)
 */

const RATIO_RE = /^\d+\/\d+$/;
const FORMULA_START_RE = /^[=+\-@\t\r]/;
const PLAIN_NUMBER_RE = /^-?\d+(\.\d+)?$/;

function toCell(val: unknown): string {
  if (val === null || val === undefined) return '""';
  let str = String(val);
  if (RATIO_RE.test(str)) return `="${str}"`;
  if (FORMULA_START_RE.test(str) && !PLAIN_NUMBER_RE.test(str)) str = `'${str}`;
  return `"${str.replace(/"/g, '""')}"`;
}

export function exportCSV(
  results: Record<string, any>[],
  headers: { key: string; label: string }[],
  filename: string
) {
  const headerRow = headers.map((h) => `"${h.label}"`).join(",");
  const rows = results.map((r) => headers.map((h) => toCell(r[h.key])).join(","));

  const csv = [headerRow, ...rows].join("\n");
  const blob = new Blob([csv], { type: "text/csv" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}
