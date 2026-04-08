# SOC Tool — Threat Intelligence Lookup Platform

A production-grade Security Operations Center (SOC) tool for bulk threat intelligence lookups across multiple providers. Paste indicators (hashes, IPs, URLs, domains), get threat verdicts, and export results as CSV.

## Features

- **Multi-type lookups**: Hash (MD5/SHA-1/SHA-256), IP address, URL, and domain analysis
- **Multi-provider support**: VirusTotal and AbuseIPDB with a pluggable provider registry
- **Bulk processing**: Paste hundreds of indicators at once, or upload TXT/CSV files
- **Smart queue engine**: Batches of 4 with 60s delays to respect free-tier API quotas
- **Resume support**: Interrupted lookups resume automatically from localStorage
- **24-hour result caching**: Avoids redundant API calls for recently checked indicators
- **Duplicate handling**: Deduplicates for API calls but preserves original input order in results
- **CSV export**: Downloads with Excel-safe formatting (prevents date misinterpretation of ratios)
- **Malicious-only filter**: Toggle to show/export only detected threats (hash checker)
- **Responsive glass UI**: Matte frosted-glass aesthetic that works on desktop, tablet, and mobile

## Tech Stack

| Layer | Technology |
|-------|-----------|
| **Framework** | React 18 with TypeScript 5 |
| **Build** | Vite 5 |
| **Styling** | Tailwind CSS 3 with custom glass design system |
| **Routing** | React Router 6 (lazy-loaded pages) |
| **State** | React hooks + localStorage persistence |
| **Backend** | Supabase Edge Functions (Deno) |
| **UI Primitives** | Radix UI (Tooltip, Dropdown, Checkbox) |
| **Icons** | Lucide React |
| **Notifications** | Sonner |

## Architecture

```
src/
├── hooks/
│   └── use-lookup.ts         # Shared lookup orchestration hook (all 4 pages use this)
├── lib/
│   ├── lookup-queue.ts       # Queue engine: batching, caching, retry, resume
│   ├── providers.ts          # Provider registry (VirusTotal, AbuseIPDB)
│   ├── csv-export.ts         # CSV generation with Excel-safe formatting
│   └── utils.ts              # Tailwind merge utility
├── components/
│   ├── CommandBar.tsx         # Unified input: textarea + file upload + provider selector
│   ├── LookupActions.tsx      # Start/stop button + filter + CSV export
│   ├── ResultsTable.tsx       # Generic results table with error handling
│   ├── ProgressBar.tsx        # Lookup progress with unique/total distinction
│   ├── QuotaWarning.tsx       # API quota exceeded alert
│   └── NavLink.tsx            # Active-state navigation link
├── pages/
│   ├── Index.tsx              # Layout shell with nav + lazy routes
│   ├── HashChecker.tsx        # Hash lookup page
│   ├── IpChecker.tsx          # IP lookup page
│   ├── UrlChecker.tsx         # URL lookup page
│   └── DomainChecker.tsx      # Domain lookup page
└── integrations/
    └── supabase/              # Auto-generated Supabase client + types

supabase/functions/
├── lookup-hashes/index.ts     # VirusTotal API proxy (hash, IP, URL, domain)
└── lookup-abuseipdb/index.ts  # AbuseIPDB API proxy (IP only)
```

## API Providers

### VirusTotal v3
- **Endpoint**: `https://www.virustotal.com/api/v3/`
- **Lookup types**: Hash, IP, URL, Domain
- **Free tier**: 4 requests/minute, 500 requests/day
- **Secret**: `VIRUSTOTAL_API_KEY` (stored as backend secret)

### AbuseIPDB v2
- **Endpoint**: `https://api.abuseipdb.com/api/v2/check`
- **Lookup types**: IP only
- **Free tier**: 1,000 checks/day
- **Secret**: `ABUSEIPDB_API_KEY` (stored as backend secret)

## Queue Engine Details

The `lookup-queue.ts` module handles all API interactions:

1. **Deduplication**: Input list is deduplicated before API calls
2. **Cache check**: 24-hour localStorage cache avoids redundant requests
3. **Batch processing**: 4 items per batch, 60-second delay between batches
4. **Retry logic**: Failed requests retry 3 times with 10-second delays
5. **Persistence**: Queue state saved to localStorage for resume on page reload
6. **Quota handling**: Stops gracefully on `QUOTA_EXCEEDED` responses
7. **Abort support**: User can stop lookups mid-batch

## Security

- API keys stored as backend secrets, never exposed to the client
- All API calls proxied through edge functions
- Input length capped at 500KB to prevent abuse
- File uploads limited to 2MB
- No `eval()`, no `dangerouslySetInnerHTML`, no dynamic code execution
- CSV export sanitizes output to prevent formula injection

## Running Locally

```bash
npm install
npm run dev
```

## Running the Project Outside Lovable

### Prerequisites

- **Node.js** >= 18
- **npm** (bundled with Node.js) or **pnpm**
- **Supabase CLI** (for running edge functions locally)
- A **Supabase project** (free tier works) — or use the hosted instance

### Environment Variables

Create a `.env` file in the project root with the following variables:

| Variable | Description |
|----------|-------------|
| `VITE_SUPABASE_URL` | Your Supabase project URL (e.g. `https://<ref>.supabase.co`) |
| `VITE_SUPABASE_PUBLISHABLE_KEY` | Supabase anon/public key for client-side auth |
| `VITE_SUPABASE_PROJECT_ID` | Supabase project reference ID |

Edge functions also require these **Supabase secrets** (set via `supabase secrets set`):

| Secret | Description |
|--------|-------------|
| `VIRUSTOTAL_API_KEY` | VirusTotal API v3 key — get one free at [virustotal.com](https://www.virustotal.com/) |
| `ABUSEIPDB_API_KEY` | AbuseIPDB API v2 key — get one free at [abuseipdb.com](https://www.abuseipdb.com/) |

### Installation

```bash
# 1. Clone the repository
git clone <repo-url>
cd <project-folder>

# 2. Install dependencies
npm install

# 3. Create .env with your Supabase credentials
cp .env.example .env   # then edit with your values

# 4. Start the development server
npm run dev
```

The app will be available at `http://localhost:5173`.

### Running Edge Functions Locally

The backend logic (API proxying) runs as Supabase Edge Functions. To run them locally:

```bash
# Start the local Supabase stack (requires Docker)
supabase start

# Serve edge functions with hot reload
supabase functions serve

# Set secrets for local development
supabase secrets set VIRUSTOTAL_API_KEY=your_key_here
supabase secrets set ABUSEIPDB_API_KEY=your_key_here
```

Update `VITE_SUPABASE_URL` in `.env` to point to your local Supabase instance (typically `http://127.0.0.1:54321`).

### Build and Deployment

```bash
# Build for production
npm run build

# Preview the production build locally
npm run preview
```

The build output is in the `dist/` folder. Deploy it to any static hosting provider:

- **Vercel**: `npx vercel --prod`
- **Netlify**: Drag-and-drop `dist/` folder or use `netlify deploy --prod --dir=dist`
- **VPS / self-hosted**: Serve `dist/` with Nginx, Caddy, or any static file server

> **Note**: Edge functions must be deployed to a Supabase project. Run `supabase functions deploy` to push them to your hosted Supabase instance.

## Recreation Prompt

> Build a React 18 + Vite + Tailwind CSS threat intelligence lookup tool called "SOC Tool". It should support 4 lookup types: Hash, IP, URL, and Domain — each as a lazy-loaded page with React Router 6. Use a dark matte glass UI aesthetic with Space Grotesk (display) and JetBrains Mono (monospace) fonts. All glass panels use consistent semi-transparent backgrounds with subtle backdrop blur.
>
> Create a unified `CommandBar` component with a multi-line textarea for pasting indicators (comma/semicolon/newline separated), a "+" button for uploading TXT/CSV files, and an adaptive provider selector dropdown that shows available API providers for the current lookup type. The provider selector should stack below the input on mobile.
>
> Implement a shared `useLookup` hook that encapsulates all lookup state: values, provider, results, loading, progress, quota status, and CSV export. This hook should use a queue engine (`lookup-queue.ts`) that processes items in batches of 4 with 60-second delays between batches to respect VirusTotal free-tier limits. The queue should deduplicate inputs, cache results for 24 hours in localStorage, retry failures 3 times with 10-second delays, persist queue state for resume on page reload, and handle `QUOTA_EXCEEDED` gracefully.
>
> Create a `LookupActions` component with a Start/Stop button, optional malicious-only filter checkbox, and CSV export button. Create a `ResultsTable` component with horizontal scrolling on mobile and friendly error messages. Create a `ProgressBar` that shows "Processing X of Y unique lookups for Z indicators" when duplicates exist.
>
> Backend: Create two Supabase Edge Functions. `lookup-hashes` proxies to VirusTotal v3 API — handling hash/IP/URL/domain lookups with proper endpoint routing and response normalization. `lookup-abuseipdb` proxies to AbuseIPDB v2 for IP checks. Both return `{ result: { input, ...fields, error } }` format. Store API keys (`VIRUSTOTAL_API_KEY`, `ABUSEIPDB_API_KEY`) as backend secrets.
>
> Provider registry: A `providers.ts` file maps provider IDs to names, supported lookup types, and edge function names. The `CommandBar` filters providers by current lookup type.
>
> CSV export should wrap ratio fields like "1/76" with `="1/76"` to prevent Excel date interpretation. All columns should be double-quote escaped.
>
> Design tokens: Use CSS custom properties for all colors (HSL format). Glass utility classes: `.glass` (main panels), `.glass-subtle` (nav pills). Semantic tokens for background, foreground, primary, destructive, muted, accent, warning, border. No sidebar tokens needed.
>
> The UI must be fully responsive: desktop (max-w-5xl centered), tablet, and mobile. The command bar provider selector should be horizontal on desktop and stack vertically on mobile. Tables must have horizontal scroll on small screens.
