# SOC Tool — Threat Intelligence Lookup Dashboard

A **Security Operations Center (SOC)** web tool for bulk threat intelligence lookups. Paste or upload hashes, IPs, URLs, or domains — get real-time detection results from VirusTotal and AbuseIPDB, and export findings as CSV.

![SOC Tool](https://img.shields.io/badge/status-active-brightgreen) ![React](https://img.shields.io/badge/React-18-blue) ![TypeScript](https://img.shields.io/badge/TypeScript-5-blue) ![Vite](https://img.shields.io/badge/Vite-5-purple)

---

## 🔍 What It Does

| Feature | Description |
|---|---|
| **Hash Lookup** | Check file hashes (MD5, SHA-1, SHA-256) against VirusTotal for malware detection ratios, file names, and engine results |
| **IP Lookup** | Query IP addresses against VirusTotal (country, ASN, detection stats) or AbuseIPDB (abuse confidence score, ISP, report history) |
| **URL Lookup** | Submit URLs to VirusTotal for scanning — returns detection ratios, categories, and reputation scores |
| **Domain Lookup** | Check domains against VirusTotal for malicious activity, categories, and reputation |
| **Bulk Input** | Paste multiple indicators separated by newlines, commas, or semicolons — or upload a `.txt`/`.csv` file |
| **CSV Export** | Export all results (or malicious-only) to CSV with one click |
| **Rate-Limit Handling** | Automatic batching (4 items/batch), retry logic, 24-hour local caching, and resume-on-refresh for interrupted lookups |
| **Provider Switching** | Switch between VirusTotal and AbuseIPDB for IP lookups via the command bar dropdown |

---

## 🏗️ Architecture

```
┌─────────────────────────────────────────────┐
│  React SPA (Vite + TypeScript + Tailwind)   │
│                                             │
│  Pages: HashChecker, IpChecker,             │
│         UrlChecker, DomainChecker           │
│                                             │
│  CommandBar → lookup-queue → Edge Functions  │
└────────────────┬────────────────────────────┘
                 │ HTTPS (Supabase Functions SDK)
                 ▼
┌─────────────────────────────────────────────┐
│  Lovable Cloud (Edge Functions)             │
│                                             │
│  lookup-hashes/   → VirusTotal API v3       │
│  lookup-abuseipdb/ → AbuseIPDB API v2       │
└─────────────────────────────────────────────┘
```

### Key Files

| Path | Purpose |
|---|---|
| `src/pages/HashChecker.tsx` | Hash lookup page with malicious-only filter |
| `src/pages/IpChecker.tsx` | IP lookup page with provider switching |
| `src/pages/UrlChecker.tsx` | URL scanning page |
| `src/pages/DomainChecker.tsx` | Domain lookup page |
| `src/components/CommandBar.tsx` | Unified input bar with file upload, textarea, and provider selector |
| `src/components/ResultsTable.tsx` | Generic results table with configurable columns |
| `src/components/ProgressBar.tsx` | Visual progress indicator during bulk lookups |
| `src/components/QuotaWarning.tsx` | API quota exceeded warning banner |
| `src/lib/lookup-queue.ts` | Batched lookup engine with caching, retry, resume, and deduplication |
| `src/lib/providers.ts` | Provider registry (VirusTotal, AbuseIPDB) |
| `src/lib/csv-export.ts` | CSV generation and download utility |
| `supabase/functions/lookup-hashes/index.ts` | Edge function proxying to VirusTotal API v3 |
| `supabase/functions/lookup-abuseipdb/index.ts` | Edge function proxying to AbuseIPDB API v2 |

---

## 🛠️ Tech Stack

| Layer | Technology |
|---|---|
| **Framework** | React 18 with TypeScript 5 |
| **Build Tool** | Vite 5 |
| **Styling** | Tailwind CSS 3 with custom glassmorphism design system |
| **Fonts** | JetBrains Mono (code/data) + Space Grotesk (display) |
| **UI Components** | shadcn/ui (checkbox, tooltip, dropdown-menu, toast, sonner) |
| **Routing** | React Router DOM 6 with lazy-loaded pages |
| **State/Cache** | React Query + localStorage (24h TTL cache) |
| **Backend** | Lovable Cloud (Supabase Edge Functions — Deno runtime) |
| **Deployment** | Lovable (auto-deploy on push) |

---

## 🔑 APIs Used

### VirusTotal API v3
- **Endpoint**: `https://www.virustotal.com/api/v3/`
- **Used for**: Hash, IP, URL, and Domain lookups
- **Auth**: API key via `VIRUSTOTAL_API_KEY` secret
- **Rate limit**: 4 requests/minute (free tier) — the app batches accordingly
- **Docs**: https://docs.virustotal.com/reference/overview

### AbuseIPDB API v2
- **Endpoint**: `https://api.abuseipdb.com/api/v2/check`
- **Used for**: IP reputation lookups (abuse confidence score, report count, ISP)
- **Auth**: API key via `ABUSEIPDB_API_KEY` secret
- **Rate limit**: Varies by plan
- **Docs**: https://docs.abuseipdb.com/

---

## ⚙️ Setup & Configuration

### Prerequisites
- Node.js 18+ and npm
- A VirusTotal API key (free at https://www.virustotal.com/gui/join-us)
- An AbuseIPDB API key (free at https://www.abuseipdb.com/register)

### Local Development

```bash
# Clone the repository
git clone <YOUR_GIT_URL>
cd <YOUR_PROJECT_NAME>

# Install dependencies
npm install

# Start dev server
npm run dev
```

### Secrets Configuration

The following secrets must be configured in Lovable Cloud (backend functions settings):

| Secret | Description |
|---|---|
| `VIRUSTOTAL_API_KEY` | Your VirusTotal API key for hash/IP/URL/domain lookups |
| `ABUSEIPDB_API_KEY` | Your AbuseIPDB API key for IP reputation checks |

---

## 🎨 Design System

The app uses a custom dark-mode glassmorphism design with:
- **Background**: Deep navy (`220 20% 7%`)
- **Primary accent**: Teal/cyan (`170 80% 50%`) with glow effects
- **Secondary accent**: Green (`140 70% 45%`)
- **Glass panels**: Semi-transparent backgrounds with blur and subtle highlights
- **Mesh gradient**: Multi-point radial gradients for depth
- **Monospace data**: JetBrains Mono for all data/input fields

---

## 📋 Recreation Prompt

> **Use this prompt to recreate this project from scratch in Lovable:**
>
> Build a SOC (Security Operations Center) threat intelligence lookup tool as a single-page React app with the following specifications:
>
> **Pages & Routing:**
> Create 4 checker pages — Hash, IP, URL, and Domain — using React Router with lazy loading. Each page has the same layout: a command bar input at top, action buttons (Lookup / Stop / Export CSV), a progress bar during lookups, and a results table below. Use a tabbed navigation bar at the top to switch between pages. Default route redirects to Hash Checker.
>
> **Command Bar Component:**
> Build a unified input component with: (1) a "+" button on the left to upload .txt/.csv files, (2) a textarea in the center for pasting indicators separated by newlines/commas/semicolons, and (3) a provider selector dropdown on the right showing available APIs for that lookup type. The provider dropdown should only appear when multiple providers exist (e.g., IP has both VirusTotal and AbuseIPDB).
>
> **Lookup Engine (lookup-queue.ts):**
> Implement a batched lookup queue that: deduplicates inputs, processes 4 items per batch with 60-second delays between batches, retries failed requests up to 3 times with 10-second delays, caches results in localStorage with 24-hour TTL, saves progress to localStorage so lookups resume if the page refreshes, maps results back to original input order (preserving duplicates in output), and supports stop/cancel mid-lookup.
>
> **Provider System (providers.ts):**
> Create a provider registry mapping provider IDs to their supported lookup types and edge function names. Start with: VirusTotal (supports hash, ip, url, domain → "lookup-hashes" function) and AbuseIPDB (supports ip → "lookup-abuseipdb" function).
>
> **Edge Functions:**
> Create two Supabase Edge Functions:
> 1. `lookup-hashes` — Proxies to VirusTotal API v3. Handles hash lookups (GET /files/{hash}), IP lookups (GET /ip_addresses/{ip}), URL lookups (POST /urls then GET /analyses/{id} with 3s delay), and domain lookups (GET /domains/{domain}). Returns normalized results with detection ratios, categories, and reputation. Uses VIRUSTOTAL_API_KEY secret.
> 2. `lookup-abuseipdb` — Proxies to AbuseIPDB API v2 check endpoint. Returns abuse confidence score, total reports, country, ISP, domain, and last reported date. Uses ABUSEIPDB_API_KEY secret.
> Both functions must handle CORS, return "QUOTA_EXCEEDED" error on 429 status, and return structured error messages for 404/400/other failures.
>
> **Results & Export:**
> Build a generic ResultsTable component that accepts configurable column definitions (key, label, optional render function, optional fallback). Detection ratio cells should be color-coded red for malicious, green for clean. Hash Checker has a "Malicious only" checkbox filter. CSV export generates and downloads a file with all columns.
>
> **Design:**
> Use a dark glassmorphism theme with deep navy background (#111318), teal/cyan primary accents, green secondary accents. Use JetBrains Mono for all data/code text and Space Grotesk for display text. Create glass utility classes with backdrop-blur, semi-transparent backgrounds, and subtle inner highlights. Add mesh gradient backgrounds with multiple radial gradients. Add glow effects on primary buttons and the heading. All styling via Tailwind CSS with HSL CSS custom properties.
>
> **Key behaviors:**
> - Progress bar shows completed/total with a pulsing animation
> - Quota warning banner appears when API rate limit is hit
> - Stop button replaces Lookup button during active lookups showing progress count
> - File upload parses text files and populates the textarea
> - Results persist in the table as they stream in one by one

---

## 📦 Scripts

| Command | Description |
|---|---|
| `npm run dev` | Start development server on port 8080 |
| `npm run build` | Production build |
| `npm run build:dev` | Development build |
| `npm run lint` | Run ESLint |
| `npm run test` | Run tests with Vitest |
| `npm run preview` | Preview production build |

---

## 📄 License

This project is private and not licensed for redistribution.
