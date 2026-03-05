# SOC Tool Backend

Lightweight Express proxy for the VirusTotal API.

## Setup

```bash
cd server
npm install
cp .env.example .env
# Edit .env and add your VT_API_KEY
npm start
```

The server runs on port 3001 by default. Set `PORT` env var to change.

## Endpoints

### POST /api/lookup

Body: `{ "type": "hash" | "ip", "value": "..." }`

Returns: `{ "result": { ... } }`
