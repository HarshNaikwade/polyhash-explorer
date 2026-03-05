import "dotenv/config";
import express from "express";
import cors from "cors";

const app = express();
app.use(cors());
app.use(express.json());

const VT_API_KEY = process.env.VT_API_KEY;
if (!VT_API_KEY) {
  console.error("ERROR: VT_API_KEY environment variable is not set");
  process.exit(1);
}

// Single VT lookup helper
async function vtLookup(type, value) {
  const trimmed = value.trim();
  const url =
    type === "ip"
      ? `https://www.virustotal.com/api/v3/ip_addresses/${trimmed}`
      : `https://www.virustotal.com/api/v3/files/${trimmed}`;

  const res = await fetch(url, { headers: { "x-apikey": VT_API_KEY } });

  if (res.status === 429) {
    return { input: trimmed, error: "QUOTA_EXCEEDED" };
  }
  if (res.status === 400) {
    const label = type === "ip" ? "Not a valid IP address" : "Not a valid hash";
    return { input: trimmed, error: label };
  }
  if (res.status === 404) {
    const label = type === "ip" ? "IP" : "Hash";
    return { input: trimmed, error: `${label} not found in VirusTotal` };
  }
  if (!res.ok) {
    return { input: trimmed, error: `API error (${res.status})` };
  }

  const data = await res.json();
  const attrs = data.data?.attributes;
  const stats = attrs?.last_analysis_stats;
  const mal = stats?.malicious ?? 0;
  const sus = stats?.suspicious ?? 0;
  const totalEngines = stats
    ? Object.values(stats).reduce((a, b) => a + (Number(b) || 0), 0)
    : null;
  const detectionRatio =
    totalEngines !== null ? `${mal + sus}/${totalEngines}` : null;

  if (type === "ip") {
    return {
      input: trimmed,
      malicious: mal,
      suspicious: sus,
      total_engines: totalEngines,
      detection_ratio: detectionRatio,
      country: attrs?.country ?? null,
      as_owner: attrs?.as_owner ?? null,
      network: attrs?.network ?? null,
      error: null,
    };
  }

  // Hash lookup - extract file name
  const fileName =
    attrs?.meaningful_name ??
    (attrs?.names?.length > 0 ? attrs.names[0] : null) ??
    attrs?.type_description ??
    null;

  return {
    input: trimmed,
    md5: attrs?.md5 ?? null,
    sha1: attrs?.sha1 ?? null,
    sha256: attrs?.sha256 ?? null,
    file_name: fileName,
    malicious: mal,
    suspicious: sus,
    total_engines: totalEngines,
    detection_ratio: detectionRatio,
    error: null,
  };
}

// Single lookup endpoint (called per-item by the frontend queue)
app.post("/api/lookup", async (req, res) => {
  try {
    const { type, value } = req.body;
    if (!value || typeof value !== "string") {
      return res.status(400).json({ error: "Provide a 'value' string" });
    }
    const result = await vtLookup(type === "ip" ? "ip" : "hash", value);
    res.json({ result });
  } catch (e) {
    res.status(500).json({ error: String(e) });
  }
});

const PORT = process.env.PORT || 3001;
app.listen(PORT, () => {
  console.log(`SOC Tool backend running on port ${PORT}`);
});
