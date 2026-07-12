# PolyHash Explorer — Machine API

REST + STIX/TAXII endpoints for external workflows (SOAR playbooks, SIEM
connectors, scripts). Base URL:

```
https://gdpnzazqwkvkfvcuwvnk.supabase.co/functions/v1
```

## One-time setup

1. **Apply the migration** `20260712000000_api_keys_and_intel.sql`
   (`supabase db push`, or paste it into the Supabase SQL editor).
2. **Deploy the functions** `api-sanitize`, `api-enrich`, `api-stix`, `taxii`
   (`supabase functions deploy <name>`). JWT verification must be **off** for
   these four — `supabase/config.toml` already declares this; if you deploy
   from the dashboard instead, toggle "Enforce JWT verification" off there.
3. **Create an API key per consumer** in the SQL editor:

   ```sql
   select create_api_key('splunk-soar');           -- returns the key ONCE, store it now
   select create_api_key('sentinel-taxii', 60);    -- optional custom rate limit/min (default 120)
   select revoke_api_key('splunk-soar');           -- kill a leaked/retired key
   ```

   Only the SHA-256 hash is stored; a lost key means issuing a new one.

## Authentication

Any of the following (all endpoints, including TAXII):

| Method | Form |
|---|---|
| Header | `x-api-key: phx_...` |
| Bearer | `Authorization: Bearer phx_...` |
| Basic (TAXII clients) | username: anything, password: `phx_...` |

Every key is rate-limited per minute (`rate_limit_per_min`, default 120);
exceeding it returns `429`.

## POST /api-sanitize — IOC sanitization

Refang, validate, classify, dedupe. Two input modes:

```bash
# Strict list mode — each entry must be one IOC
curl -s "$BASE/api-sanitize" -H "x-api-key: $KEY" -H "Content-Type: application/json" \
  -d '{"iocs": ["1.2.3[.]4", "hxxps://evil[.]com/x", "D41D8CD98F00B204E9800998ECF8427E", "not-an-ioc"]}'

# Free-text mode — paste an email body / ticket / report
curl -s "$BASE/api-sanitize" -H "x-api-key: $KEY" -H "Content-Type: application/json" \
  -d '{"text": "user clicked hxxps://bad[.]site/a.exe from 45.67.89[.]10."}'
```

Response:

```json
{
  "client": "splunk-soar",
  "count": 2,
  "iocs": [
    { "value": "1.2.3.4", "type": "ip", "defanged": "1[.]2[.]3[.]4", "original": "1.2.3[.]4" },
    { "value": "https://evil.com/x", "type": "url", "defanged": "hxxps://evil[.]com/x" }
  ],
  "rejected": [ { "input": "not-an-ioc", "reason": "Not recognizable as hash, IP, URL, or domain" } ]
}
```

Notes: hashes/domains are lowercased, URLs normalized; private/reserved IPs
are returned with `"private": true`; free-text extraction skips filename-like
tokens (`report.docx`) and hosts already captured inside URLs. Limits: 5 000
list items or 256 KB of text per call.

## POST /api-enrich — single-IOC enrichment (SOAR)

Fans out to all applicable providers (VirusTotal, AbuseIPDB, OTX,
MalwareBazaar, CIRCL, URLhaus, GreyNoise, InternetDB) through the shared
cache/quota layer and aggregates a verdict.

```bash
curl -s "$BASE/api-enrich" -H "x-api-key: $KEY" -H "Content-Type: application/json" \
  -d '{"value": "45.67.89[.]10"}'
```

```json
{
  "indicator": "45.67.89.10",
  "type": "ip",
  "verdict": "malicious",            // malicious | suspicious | unknown
  "confidence": 75,
  "sources": [ { "provider": "abuseipdb", "vote": "malicious", "detail": "abuse confidence 100%" } ],
  "providers": { "abuseipdb": { "...": "raw normalized result per provider" } }
}
```

Optional body fields: `type` (skip auto-classification), `providers`
(subset, e.g. `["virustotal","greynoise"]`), `allowSubmit: true` (permit VT
URL submission for unknown URLs). Private IPs return `verdict: "unknown"`
without querying providers. Each enrichment also feeds the STIX/TAXII intel
collection below.

## Intel feed (STIX 2.1 / TAXII 2.1)

The feed is **derived from lookups this instance has performed** — an
"IOCs our team investigated and found bad" feed, not a general collection
pipeline. Verdict aggregation per indicator:

| Provider | malicious when | notes |
|---|---|---|
| VirusTotal | ≥3 engines | 1–2 flags → suspicious |
| AbuseIPDB | confidence ≥80% | ≥25% → suspicious |
| URLhaus | listed | |
| MalwareBazaar | sample present | |
| GreyNoise | classification=malicious | benign/RIOT → trusted-clean |
| OTX | never alone | ≥3 pulses → suspicious (corroboration) |
| CIRCL hashlookup | — | known-good → trusted-clean (suppresses/downgrades) |

Only the aggregated verdict + provider vote summaries are exposed — never raw
upstream payloads (keeps redistribution inside provider free-tier terms; for
internal SIEM use only, do not republish the feed).

### GET /api-stix — STIX 2.1 bundle export

```bash
curl -s "$BASE/api-stix?since=2026-07-01T00:00:00Z&verdict=malicious&types=ip,url" -H "x-api-key: $KEY"
```

Returns a `bundle` of `indicator` SDOs (+ producer `identity`). Params:
`since`, `types`, `verdict=malicious`, `limit` (≤5000), `offset`. Pagination
signaled via `X-PolyHash-More` / `X-PolyHash-Next-Offset` headers. Feed this
to Microsoft Sentinel's upload-indicators API, or anything that eats STIX.

### TAXII 2.1 server

| Resource | URL |
|---|---|
| Discovery | `$BASE/taxii/taxii2/` |
| API root | `$BASE/taxii/api/` |
| Collections | `$BASE/taxii/api/collections/` |
| Objects | `$BASE/taxii/api/collections/3f6c2a9e-1b4d-4c8a-9f27-6e5d0b8a4c13/objects/` |

Collection ID (fixed): `3f6c2a9e-1b4d-4c8a-9f27-6e5d0b8a4c13`. Supports
`added_after`, `limit` (≤500), `next` cursor, `match[id]`, manifest, and
single-object fetch. STIX indicator IDs are deterministic — the same IOC
always keeps the same `indicator--<uuid5>` across pulls.

Indicator validity: `valid_until` = last_seen + 30 d (IP), 90 d (URL/domain),
365 d (hash). Re-lookups extend `last_seen`; verdict changes bump `modified`.

#### Microsoft Sentinel (TAXII connector)

Data connectors → **Threat Intelligence – TAXII**:
- API root URL: `https://gdpnzazqwkvkfvcuwvnk.supabase.co/functions/v1/taxii/api/`
- Collection ID: `3f6c2a9e-1b4d-4c8a-9f27-6e5d0b8a4c13`
- Username: `sentinel` (anything), Password: your `phx_...` key
- Polling: once an hour is plenty.

#### Splunk ES
Threat intel framework → add a TAXII 2.1 feed with the same API root /
collection / Basic credentials. (SOAR playbooks should call `/api-enrich`
and `/api-sanitize` directly instead.)

#### QRadar
Threat intel app → TAXII 2.1 source → same values; map indicators into
reference sets.

## Operational notes

- **Feed size/behavior**: indicators enter the feed when any cached lookup
  aggregates to malicious/suspicious, and are deleted if a later re-lookup
  aggregates clean. `date_added` (TAXII) is stable (`first_seen`).
- **Rate limiting** applies only to these four API functions. The original
  browser-facing lookup functions still have open CORS and no rate limiting
  (deferred item from 2026-07-06).
- **Quota**: `/api-enrich` consumes the same shared provider quotas as the
  web UI (VT 500/day etc.). Batch enrichment of thousands of IOCs will
  exhaust them — use the web UI's BYOK flow or spread over time.
