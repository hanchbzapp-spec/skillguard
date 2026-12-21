# SkillGuard counter

Serves the threat data and counts who picks it up. Cloudflare Workers + D1.

Four numbers come out of this:

- **Visits / visitors** — the homepage being opened, and how many different people
- **Downloads** — clicks on the download button
- **Active machines** — programs that actually check for updates

The last one is the one that matters. A download that never runs never checks in.

## What it stores

| Stored | Not stored |
|---|---|
| Day | IP addresses |
| Program version | City, coordinates |
| Threat-data version | User names |
| Country (2 letters) | File paths |
| Referring domain | Full referring URL |
| A counter | Scan results |

Install identifiers are hashed with a **monthly-rotating salt** before they are
written, and the original is never stored. The same machine gets a different
value next month, so long-term tracking is not possible.

Website visitors are counted the same way but with a **daily-rotating salt**:
the connecting address and browser string are hashed, only the hash is written,
and the same person gets a different value tomorrow. Nothing is stored in the
visitor's browser — no cookie, no localStorage — so no consent banner is needed.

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
skillguard --feed-url https://skillguard.hallyu.workers.dev
```

…and on the website, set `COUNTER` and `VISITS` in `index.html` to
`https://skillguard.hallyu.workers.dev/hit` and `…/v`.

## Updating an existing deployment

`schema.sql` only uses `CREATE TABLE IF NOT EXISTS`, so re-running it is safe
and adds the two new visit tables without touching what is already there:

```sh
wrangler d1 execute skillguard --remote --file=schema.sql
wrangler deploy
```

Run this **before** deploying — the dashboard queries the new tables and will
error until they exist.

## Picking a period

The dashboard defaults to the last 30 days. The chips at the top switch to
7 / 30 / 90 / 180 days, and the two date boxes beside them show any range
(`/admin?key=…&from=2026-12-01&to=2026-12-21`). The same range downloads as
CSV from the link next to the day-by-day table.

## Endpoints

| Path | Purpose |
|---|---|
| `GET /data/index.json` | Update check — **counted** |
| `GET /data/feed.json` | Threat list — not counted (only fetched when it changed) |
| `POST /hit` | Download click |
| `POST /v` | Homepage visit |
| `GET /admin?key=…` | Dashboard |
| `GET /admin.csv?key=…&from=&to=` | Day-by-day numbers as CSV |
| `GET /health` | Liveness |

`/admin` returns 404 without the right key, and is marked `noindex`.

## Cost

Cloudflare's free tier covers 100,000 requests a day. One client checks in
once a day, so that is roughly 100,000 machines before anything is due.
