# Operational Runbooks

Quick copy-paste playbooks for operating Ace Kicker in production. For URLs and IDs, see [LINKS.md](./LINKS.md).

---

## 1. Backend Deploy (Fly.io Production)

```bash
cd ~/workspace/poker-backend
flyctl deploy --config fly.toml --remote-only
```

Verify live endpoints after deploy:
```bash
curl -sS -i https://acekicker.app/healthz
curl -sS -i https://acekicker.app/.well-known/apple-app-site-association
curl -sS -i https://acekicker.app/.well-known/assetlinks.json
```

Notes:
- `ci.yml` includes a `deploy-fly` job that stays skipped unless `FLY_API_TOKEN` is set in GitHub Secrets. Deploys are manual by design.
- For infrastructure metrics (CPU, RAM, HTTP, WS), use `https://fly-metrics.net`.

---

## 2. Neon Postgres & `grafana_ro` Role

- **Production project:** `club-poker-prod` (`production` branch, database `neondb`).
- **Migrations:** live under `poker-backend/migrations/` and run automatically on server boot (`POKER_RUN_MIGRATIONS = "true"` in `fly.toml`).
  - Migration `0032_security_p0_hardening.sql` deactivates the legacy seeded promo codes (`HOMEGAME10`, `BETA20`, `FRIENDS50`), creates `deleted_identity_tombstones`, and adds `users.identity_tombstoned BOOLEAN NOT NULL DEFAULT FALSE`.
- **Security & WAL Environment Variables (Wave 1 P0 Hardening):**
  - `POKER_WAL_KEYRING_HEX`: comma-separated `<key_id>:<64-hex>,...` entries (first entry is active sealing key; trailing entries remain readable for decryption during rotation). Takes precedence over `POKER_WAL_MASTER_KEY_HEX` + `POKER_WAL_KEY_ID`. Key bytes are zeroized on drop.
  - `POKER_WAL_ALLOW_PLAINTEXT_FALLBACK`: default `false` (fail-closed). Set to `true` **only** during a one-time migration from legacy plaintext `PWS6` snapshots or WAL entries while a WAL cipher is enabled; unset immediately after snapshots rotate to `PWE1`.
  - `POKER_TOMBSTONE_HMAC_KEY`: optional dedicated secret/64-char hex key for computing irreversible `HMAC-SHA256` digests stored in `deleted_identity_tombstones` on `DELETE /v1/users/me`. If unset, a domain-separated subkey is derived from `POKER_JWT_SECRET`.
- **Availability & Resource Envelopes (`256 MB` Fly VM):**
  - `fly.toml` `[http_service.concurrency]` is capped at `hard_limit = 1500`, `soft_limit = 1000`.
  - `/ws` enforces `1000` global and `10` per-IP (IPv6 normalized to `/64`) concurrent upgrades (`429 ws_connection_limit_exceeded` before upgrade, released on socket drop), a per-socket inbound limiter (`20 msg/s`, burst `40`), bounded `TableActor` mailboxes (`1024`), and tournament lobby observer caps (`<= 2/user`, `<= 500/tournament`).
  - Behind Fly Proxy (`TlsMode::Proxy`), client IP extraction trusts strictly `Fly-Client-IP`.
  - Rate limiters: `POKER_REDEEM_RATE_LIMIT_RPM` (default `10 rpm/IP`) also covers `/tourney/{code}` and `/v1/tournaments/invite/{code}`; `/v1/stats/players/*` is limited to `15 req/min` per user; admin routes (`POST /v1/billing/promo-codes`, `PUT /v1/admin/config`) are limited to `5 req/min` per IP.
  - Club ledger PNG exports are zlib-compressed (`flate2`), capped at `200` member rows (`4600px` max height), and guarded by a `Semaphore(2)` (`503 export_busy` after `2s`).
- **Wave 2 Edge, Metrics & Admin Env Vars:**
  - `POKER_METRICS_TOKEN`: optional bearer token gating `GET /metrics` (always rate-limited; health probes `/health`, `/healthz`, `/readyz` stay public and exempt).
  - `POKER_PROMO_ADMIN_SECRET`: strictly required for `POST /v1/billing/promo-codes` and `PUT /v1/admin/config` (unauthenticated `POKER_ALLOW_DEV_LOGIN` fallback removed; compared via SHA-256 constant-time digest).
  - `POKER_GOOGLE_PUBSUB_SERVICE_ACCOUNT_EMAIL`: expected Pub/Sub OIDC sender email claim (warns loudly in non-dev mode if unset).
  - Security headers (`Strict-Transport-Security`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and `Content-Security-Policy` on HTML pages) are emitted globally.
  - Remote config `PUT /v1/admin/config` enforces `https://` allowlisted hosts (`acekicker.app`, `apps.apple.com`, `play.google.com`) on `urls.*` and numeric bounds on `stats.*` prices/thresholds and `tournaments.*` caps.
  - WAL snapshots write magic `PWS7` (adding bounded `saved_timebanks` persistence) while remaining backward-compatible reading `PWS1`–`PWS6`.
- **Promo Codes:** `POST /v1/billing/redeem` enforces `remote_config.billing.promo_redemption_enabled` server-side (`403 promo_redemption_disabled` when off). Legacy seeded codes are deactivated by migration `0032`; dev/sandbox must explicitly enable remote config and activate/seed sandbox codes.
- **Read-only Grafana role:** [infra/grafana/create_readonly_role.sql](../infra/grafana/create_readonly_role.sql).
  - Rotate password anytime in Neon SQL Editor:
    ```sql
    ALTER ROLE grafana_ro WITH PASSWORD 'your-new-strong-password';
    ```
  - Then update the password in Grafana → **Connections → Data sources → `Neon Postgres (grafana_ro)`** → **Save & test**.
  - Verify least privilege:
    ```sql
    SET ROLE grafana_ro;
    SELECT * FROM v_pm_ceo_scorecard; -- MUST succeed
    SELECT * FROM users;              -- MUST fail with permission denied
    RESET ROLE;
    ```

---

## 3. Grafana Cloud CEO & CTO Dashboards

- **CEO Scorecard:** `https://pinkpiano1301.grafana.net/d/acekicker-ceo-scorecard/ace-kicker-e28094-ceo-scorecard` (`infra/grafana/dashboards/ceo_metrics.json`)
- **CTO Tech Metrics:** `https://pinkpiano1301.grafana.net/d/acekicker-cto-metrics/ace-kicker-e28094-cto-tech-metrics` (`infra/grafana/dashboards/cto_metrics.json`)
- **Important gotchas:**
  1. Keep auto-refresh set to **`Off`** so Grafana does not prevent Neon's serverless compute from scaling to zero (manually toggle `30s` during live playtests/incidents).
  2. When importing JSON manually, ensure Postgres plugin type is `grafana-postgresql-datasource` (not `postgres`).
  3. On narrower laptop screens, collapse Grafana's left sidebar (`≡`) so tables show all columns cleanly.
  4. Verify `v_cto_*` grants in Neon after running migration `0023`:
     ```sql
     SET ROLE grafana_ro;
     SELECT * FROM v_cto_db_overview;
     SELECT * FROM v_cto_table_storage LIMIT 5;
     RESET ROLE;
     ```

---

## 4. Daily Grievance & Sentry Digest (GitHub Actions)

- Workflow: `.github/workflows/daily_grievance_digest.yml`
- Script: `scripts/daily_grievance_digest.py` (renders styled HTML email + auto-discovers active Gemini Flash model for RCA).
- Required GitHub Repository Secrets: `PROD_DATABASE_URL`, `SENTRY_AUTH_TOKEN`, `GEMINI_API_KEY`, and `RESEND_API_KEY` (or `GMAIL_ADDRESS` + `GMAIL_APP_PASSWORD`).
- Because `pocker-backend` uses Git SHA-256 object format, workflows must stay on **`actions/checkout@v6`** and **`actions/setup-python@v6`** (older versions fail checkout).

---

## 5. Universal Links (iOS) & App Links (Android)

Share links (`/h/{slug}`, `/t/{code}`, `/join/{code}`) use `https://acekicker.app` (prod) and `https://staging.acekicker.app` (staging).

- **iOS:**
  - Capability `ASSOCIATED_DOMAINS` must stay enabled on `com.shekhardokania.clubpoker` in App Store Connect.
  - Entitlements live in `poker-ios/Sources/ClubPokerApp/ClubPoker.entitlements`.
  - **Testing tip:** Tap links from **Notes, Messages, or WhatsApp** (typing directly in Safari's address bar bypasses Universal Links). Reinstall if an older build predates the capability.
- **Android:**
  - `android:autoVerify="true"` is configured in `poker-android/app/src/main/AndroidManifest.xml`.
  - **Play Store signing key:** set/update on Fly without code changes:
    ```bash
    flyctl secrets set --app club-poker-backend ANDROID_PLAY_SIGNING_SHA256="<AA:BB:...>"
    ```
  - **Testing tip:** If Chrome still opens instead of the app, go to **App info → Open by default → Add link** and verify `acekicker.app` is enabled (or reinstall so Android re-verifies).

---

## 6. Incident Quick Playbooks

### External TestFlight testers still see an old build
- `Dealers Beta External` does **NOT** auto-receive new uploads.
- After a TestFlight upload reaches `processingState = VALID`, attach it to group `ffa16ea2-748b-4bb8-a93d-99f396a22174` and submit `POST /v1/betaAppReviewSubmissions` (see [RELEASE_CHECKLIST.md](./RELEASE_CHECKLIST.md)).

### Android install fails with `INSTALL_FAILED_UPDATE_INCOMPATIBLE`
- The device has the **Play Store** build installed (different signing cert from local debug).
- Run `adb uninstall com.shekhardokania.clubpoker` only if replacing with a debug build is intended.

### Shared hand link shows `"Summary only (no action steps)"`
- Shared replay snapshots in `hand_share_links.replay_json` must include `timeline` (`RedactedReplayDto` in `crates/poker-pg/src/codec.rs`).
- `get_public_share_replay` in `crates/poker-pg/src/history_repo.rs` also `LEFT JOIN`s `hand_records` to backfill legacy links automatically.

### Players report lag while WebSocket stays connected
- The top-bar signal dot turns **Amber** at `120–300ms` RTT and **Red** at `> 300ms` RTT.
- The `"Poor or Lost Connection"` banner only appears when the socket drops to `RECONNECTING` / `DISCONNECTED`.
- Check `fly-metrics.net` (CPU/RAM/network) and Neon compute health.
