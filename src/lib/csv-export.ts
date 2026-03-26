/**
 * Exports results to CSV, forcing text format for ratio fields to prevent
 * spreadsheet date interpretation (e.g. 1/76 → Jan/76).
 */
export function exportCSV(
  results: Record<string, any>[],
  headers: { key: string; label: string }[],
  filename: string
) {
  const headerRow = headers.map((h) => `"${h.label}"`).join(",");

  const rows = results.map((r) =>
    headers
      .map((h) => {
        const val = r[h.key];
        if (val === null || val === undefined) return '""';
        const str = String(val);
        // Force text: prefix with = to prevent Excel date interpretation for ratio patterns
        if (/^\d+\/\d+$/.test(str)) {
          return `="${str}"`;
        }
        return `"${str.replace(/"/g, '""')}"`;
      })
      .join(",")
  );

  const csv = [headerRow, ...rows].join("\n");
  const blob = new Blob([csv], { type: "text/csv" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}
