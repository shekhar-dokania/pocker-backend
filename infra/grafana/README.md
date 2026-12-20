# Ace Kicker — CEO & CTO Dashboards (Grafana Cloud + Neon + Fly + Sentry)

Zero-PII, read-only executive and engineering dashboards backed by our `v_pm_*` / `v_cto_*` views ([0019_pm_analytics_views.sql](../../migrations/0019_pm_analytics_views.sql), [0021_pm_product_views.sql](../../migrations/0021_pm_product_views.sql), [0023_cto_tech_views.sql](../../migrations/0023_cto_tech_views.sql)), Fly.io Managed Prometheus, and Sentry.

> **Canonical dashboards:**
> - `infra/grafana/dashboards/ceo_metrics.json` — **Ace Kicker — CEO Scorecard**
> - `infra/grafana/dashboards/cto_metrics.json` — **Ace Kicker — CTO Tech Metrics**

## 1. Create the Read-Only Neon Role (One-Time)

1. Open your **Neon Console → SQL Editor** (production branch).
2. Copy [create_readonly_role.sql](./create_readonly_role.sql).
3. Replace `REPLACE_WITH_STRONG_PASSWORD` with a strong generated password and run it.
4. Note your Neon connection details (**host**, **database**, **user** `grafana_ro`, **password**, **SSL mode** `require`).
   - Prefer the **pooled** or direct Neon endpoint (`ep-...neon.tech:5432`, SSL `require`).

> **Security:** `grafana_ro` only has `SELECT` on the `v_pm_*` and `v_cto_*` views. It cannot write data or read raw PII tables (`users`, `auth_bindings`, `refresh_tokens`, `hand_records`).

## 2. Option A — Grafana Cloud Free Tier (Recommended)

1. Sign up / log in at <https://grafana.com/products/cloud/> (Free tier: 3 users, works on phone & browser, zero server to run).
2. Go to **Connections → Data sources → Add data source → PostgreSQL**:
   - **Host URL:** `<your-neon-host>:5432`
   - **Database name:** `<your-neon-db>`
   - **Username:** `grafana_ro`
   - **Password:** `<password from step 1>`
   - **TLS/SSL Mode:** `require`
   - Click **Save & test**.
3. Go to **Dashboards → New → Import → Upload JSON file**:
   - Upload [dashboards/ceo_metrics.json](./dashboards/ceo_metrics.json).
   - Select your Neon PostgreSQL data source when prompted (`DS_NEON`).
4. Keep **auto-refresh set to `Off`** (default in the JSON) so Grafana doesn't keep Neon's serverless compute awake 24/7.

## 3. Option B — Local Docker

```bash
cd infra/grafana
GRAFANA_ADMIN_PASSWORD='pick-a-strong-password' docker compose up -d
```

Open <http://localhost:3000>, add the Neon PostgreSQL datasource (`grafana_ro`, SSL `require`), and import `dashboards/ceo_metrics.json`.

## What's Inside `ceo_metrics.json`

1. **North Star KPIs** — `DAU (24h)`, `WAU (7d)`, `MAU (30d)`, `DAU/MAU Stickiness %`, `Hands (24h)`, `Active Clubs (7d)`, `Paying Hosts`, `Open Grievances`
2. **Growth & Activation** — Daily signups, age verified, activated within 24h, activation rate %
3. **Engagement & Variants** — Daily hands by variant (`NLH` / `PLO4` / `ROE`), daily active players & avg players/hand, feature adoption (Showdowns, RIT, Double Board, Rabbit Hunt)
4. **Credit Economy & Monetization** — Credits minted vs burned, active spenders, economy by reason, IAP purchased vs revoked
5. **Club Liquidity & Trust/Safety** — Top clubs table & grievance ticket resolution health

## What's Inside `cto_metrics.json`

1. **System Health Snapshot** — Active Tables, Live WS Conns, HTTP 5xx Rate (5m), API p95 Latency, Fly RAM Used %, PG Pool Active, DB Size (MB), Stale Tables >24h
2. **HTTP API & Edge Traffic** — Request rate by status class, API latency p50/p95/p99, Fly Edge HTTP responses, rate-limit `429`/min, PG pool connections
3. **Real-Time Engine & WebSockets** — Live WS connections & tables, action / WAL / reconnect p95 latency, WS drops / upgrade errors / billing tick failures
4. **Fly.io Compute & Network (`sin`)** — VM CPU %, RAM & Swap vs limits, Network RX/TX KB/s
5. **Neon Postgres & Persistence Health** — Integrity & capacity snapshot, table storage/bloat/autovacuum health, daily hand JSON volume, live tables audit, auth & push tokens
6. **Errors & Crashes (Sentry)** — Unresolved issues across `poker-server`, `poker-ios`, and `poker-android` in org `ace-kicker`

### Additional Datasources for `cto_metrics.json`
- **Fly.io Prometheus (`prometheus`):**
  - URL: `https://api.fly.io/prometheus/personal`
  - Custom HTTP Header: `Authorization` = output of `fly tokens create readonly personal --name "grafana-cloud-cto-ro"` (keep the `FlyV1 ` prefix).
- **Sentry (`grafana-sentry-datasource`):**
  - URL: `https://us.sentry.io`, Organization: `ace-kicker`, read-only Auth Token (`org:read`, `project:read`, `event:read`).
