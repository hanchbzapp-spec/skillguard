# SkillGuard counter

Serves the threat data and counts who picks it up. Cloudflare Workers + D1.

Two numbers come out of this:

- **Downloads** — clicks on the download button
- **Active machines** — programs that actually check for updates

The second is the one that matters. A download that never runs never checks in.

## What it stores

| Stored | Not stored |
|---|---|
| Day | IP addresses |
| Program version | City, coordinates |
| Threat-data version | User names |
| Country (2 letters) | File paths |
| A counter | Scan results |

Install identifiers are hashed with a **monthly-rotating salt** before they are
written, and the original is never stored. The same machine gets a different
value next month, so long-term tracking is not possible.

Records older than 400 days delete themselves.

## Setup

```sh
npm i -g wrangler          # or use npx
wrangler login

wrangler d1 create skillguard
#   → copy the database_id into wrangler.toml

wrangler d1 execute skillguard --remote --file=schema.sql

wrangler secret put ADMIN_KEY     # password for the dashboard
wrangler secret put SALT          # any long random string

# point DATA_BASE in wrangler.toml at wherever data/feed.json lives
wrangler deploy
```

Then set the client's feed URL to the worker:

```sh
skillguard --feed-url https://skillguard.YOUR-SUBDOMAIN.workers.dev
```

…and on the website, set `COUNTER` in `index.html` to
`https://skillguard.YOUR-SUBDOMAIN.workers.dev/hit`.

## Endpoints

| Path | Purpose |
|---|---|
| `GET /data/index.json` | Update check — **counted** |
| `GET /data/feed.json` | Threat list — not counted (only fetched when it changed) |
| `POST /hit` | Download click |
| `GET /admin?key=…` | Dashboard |
| `GET /health` | Liveness |

`/admin` returns 404 without the right key, and is marked `noindex`.

## Cost

Cloudflare's free tier covers 100,000 requests a day. One client checks in
once a day, so that is roughly 100,000 machines before anything is due.
