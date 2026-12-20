# Ace Kicker — CEO Metrics Dashboard (Grafana + Neon Postgres)

Zero-backend-change, read-only executive dashboard backed directly by our existing `v_pm_*` views ([0019_pm_analytics_views.sql](../../migrations/0019_pm_analytics_views.sql) and [0021_pm_product_views.sql](../../migrations/0021_pm_product_views.sql)).

> **Canonical dashboard:** `infra/grafana/dashboards/ceo_metrics.json` is the single maintained CEO dashboard (superseding earlier drafts under `ops/`).

## 1. Create the Read-Only Neon Role (One-Time)

1. Open your **Neon Console → SQL Editor** (production branch).
2. Copy [create_readonly_role.sql](./create_readonly_role.sql).
3. Replace `REPLACE_WITH_STRONG_PASSWORD` with a strong generated password and run it.
4. Note your Neon connection details (**host**, **database**, **user** `grafana_ro`, **password**, **SSL mode** `require`).
   - Prefer the **pooled** or direct Neon endpoint (`ep-...neon.tech:5432`, SSL `require`).

> **Security:** `grafana_ro` only has `SELECT` on the 9 `v_pm_*` views. It cannot write data or read raw PII tables (`users`, `auth_bindings`, `refresh_tokens`, `hand_records`).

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
