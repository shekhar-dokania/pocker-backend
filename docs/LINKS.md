# Ace Kicker — Links, IDs & Secret Inventory

> **Security Rule:** Never store passwords, API keys, tokens, or connection strings in this repo. This file records only **non-secret** URLs, identifiers, and secret *names*.

## Domains & Public Endpoints

| Environment | Web / Share Origin | API Origin | Health Check |
| :--- | :--- | :--- | :--- |
| **Production** | `https://acekicker.app` | `https://api.acekicker.app` | `https://acekicker.app/healthz` |
| **Staging** | `https://staging.acekicker.app` | `https://staging-api.acekicker.app` | `https://staging.acekicker.app/healthz` |

Share & deep-link paths served on `acekicker.app`:
- `/h/{slug}` — Shared hand replay (web HTML + Universal/App Link)
- `/t/{code}` — Table invite
- `/join/{code}` — Club invite
- `/.well-known/apple-app-site-association` — iOS Universal Links verification
- `/.well-known/assetlinks.json` — Android App Links verification

## Repositories & GitHub Actions

| Repo | GitHub Remote |
| :--- | :--- |
| Backend | `shekhar-dokania/pocker-backend` (uses Git **SHA-256** object format — use `actions/checkout@v6`) |
| iOS | `shekhar-dokania/poker-ios` |
| Android | `shekhar-dokania/poker-android` |

Key workflows in `poker-backend`:
- **CI** (`.github/workflows/ci.yml`) — rustfmt, clippy, unit tests, simulation chaos gate
- **Daily Grievance & Sentry Digest** (`.github/workflows/daily_grievance_digest.yml`) — HTML email report with Gemini RCA

## Infrastructure & Observability

| Service | Resource / URL | Notes |
| :--- | :--- | :--- |
| **Fly.io (Prod)** | App `club-poker-backend`, region `sin` | Config: `fly.toml` |
| **Fly.io (Infra Metrics)** | `https://fly-metrics.net` | Managed Prometheus/Grafana for CPU/RAM/HTTP/WS |
| **Fly.io (Sandbox)** | Config: `fly.sandbox.toml` | Staging/sandbox environment |
| **Neon Postgres (Prod)** | Project `club-poker-prod` (`snowy-firefly-75020560`) | Branch `production`, DB `neondb`, region AWS Singapore |
| **Neon Host (Prod)** | `ep-cold-butterfly-bip1jbwd.c-5.ap-southeast-1.aws.neon.tech:5432` | TLS/SSL Mode: `require` |
| **Grafana Cloud** | `https://pinkpiano1301.grafana.net` | Free Tier stack |
| **CEO Scorecard** | `https://pinkpiano1301.grafana.net/d/acekicker-ceo-scorecard/ace-kicker-e28094-ceo-scorecard` | Auto-refresh **Off** (saves Neon compute) |
| **CTO Tech Metrics** | `https://pinkpiano1301.grafana.net/d/acekicker-cto-metrics/ace-kicker-e28094-cto-tech-metrics` | Auto-refresh **Off** (Fly Prom + Neon + Sentry) |
| **Grafana Datasource (Neon)** | `Neon Postgres (grafana_ro)` (UID `fg7tirkuw87i8c`) | Read-only role on `v_pm_*` & `v_cto_*` views only |
| **Grafana Datasource (Fly)** | `Fly.io Prometheus` (UID `bg7v33wid9gcgb`) | `https://api.fly.io/prometheus/personal` (read-only Fly org token) |
| **Grafana Datasource (Sentry)** | `Sentry` (UID `bg7v37n9p24g0d`) | Org `ace-kicker` (`poker-server`, `poker-ios`, `poker-android`) |
| **Sentry** | `sentry.io` | Errors, traces, iOS app-hang monitoring |

## Mobile App Identifiers

| Platform | Identifier | Value |
| :--- | :--- | :--- |
| **Both** | Bundle ID / Package Name | `com.shekhardokania.clubpoker` |
| **iOS** | Apple Team ID | `RNUYCRA6B6` |
| **iOS** | App Store Connect Apple ID | `6846965652` |
| **iOS** | External TestFlight Group | `Dealers Beta External` (`ffa16ea2-748b-4bb8-a93d-99f396a22174`) |
| **Android** | Upload Keystore Cert SHA-256 | `43:17:8B:A2:DE:99:D1:9E:E2:42:81:E5:D6:F4:36:43:D3:67:BB:F2:98:D9:46:B3:51:F1:C2:63:2C:A7:07:89` |
| **Android** | Debug Keystore Cert SHA-256 | `FE:5B:FB:E7:39:C0:AF:05:7B:DA:F6:20:51:30:D4:C1:CD:26:A4:65:CC:C8:45:01:ED:5D:D7:BE:77:C1:CE:DB` |
| **Android** | Play App Signing Cert SHA-256 | `B5:6A:5F:4E:92:0D:4E:32:1D:6C:FD:33:6B:B6:E5:92:35:BC:24:74:60:4F:DA:AF:FC:89:7A:25:08:BA:16:E1` |

## Secret Names (Where Each Lives)

| Location | Secret Name | Purpose |
| :--- | :--- | :--- |
| **Local Mac** | `~/.appstoreconnect/clubpoker_asc.env` | `ASC_KEY_ID`, `ASC_ISSUER_ID`, `ASC_KEY_PATH` for Xcode/ASC API |
| **Local Mac** | `poker-backend/.env.local` | Local dev DB URL & config (never prod!) |
| **Fly Secrets (`club-poker-backend`)** | `ANDROID_PLAY_SIGNING_SHA256` | Play Store App Signing SHA-256 appended to `assetlinks.json` |
| **GitHub Secrets (`pocker-backend`)** | `PROD_DATABASE_URL` | Neon read/query connection string for daily digest |
| **GitHub Secrets (`pocker-backend`)** | `SENTRY_AUTH_TOKEN` | Sentry API token with event read scope for daily digest |
| **GitHub Secrets (`pocker-backend`)** | `GEMINI_API_KEY` | Gemini API key for RCA summaries in daily digest |
| **GitHub Secrets (`pocker-backend`)** | `RESEND_API_KEY` or `GMAIL_ADDRESS` / `GMAIL_APP_PASSWORD` | Email delivery for daily digest |
| **Neon SQL Role** | `grafana_ro` | Read-only Postgres user for Grafana Cloud |
