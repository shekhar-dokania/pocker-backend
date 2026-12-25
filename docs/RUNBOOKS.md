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
- `ci.yml` defines `deploy-staging` (pushes to `main`/`master` or `workflow_dispatch` with `target=staging`) and `deploy-prod` (tags `v*` or `workflow_dispatch` with `target=prod`, gated on GitHub `production` environment protection and `supply-chain-security`). Both skip cleanly if `FLY_API_TOKEN` is unset.
- `fly.toml` currently keeps `min_machines_running = 0` (`auto_stop_machines = "suspend"`, `256mb` RAM + `256 MB` swap) for cost savings during testing; bump to `min_machines_running = 1` before public scale to avoid cold-start latency and live WebSocket / tournament-clock suspension.
- For infrastructure metrics (CPU, RAM, HTTP, WS), use `https://fly-metrics.net`.

### Fly.io Release Rollback (`flyctl releases rollback`)

If a production release exhibits elevated 5xx errors, WAL recovery anomalies, or fails `synthetic_probe.py --env prod --readonly`:

```bash
cd ~/workspace/poker-backend
# 1. Inspect recent releases and identify the last known-good version (e.g., v42)
flyctl releases --app club-poker-backend

# 2. Roll back immediately to the previous known-good image
flyctl releases rollback <PREVIOUS_IMAGE_OR_VERSION> --app club-poker-backend

# 3. Verify health, WAL recovery logs, and read-only synthetic probe
flyctl logs --app club-poker-backend --no-tail | tail -n 80
curl -sS -i https://acekicker.app/healthz
curl -sS -i https://acekicker.app/readyz
python3 scripts/synthetic_probe.py --env prod --readonly
```

Note: Because Postgres migrations follow expand-and-contract rules, rolling back the application image is safe against additive schema changes; never run destructive `DROP` migrations in the same release as code changes.

---

## 2. Neon Postgres & `grafana_ro` Role

- **Production project:** `club-poker-prod` (`production` branch, database `neondb`).
- **Migrations:** live under `poker-backend/migrations/` and run automatically on server boot (`POKER_RUN_MIGRATIONS = "true"` in `fly.toml`).
  - Migration `0032_security_p0_hardening.sql` deactivates the legacy seeded promo codes (`HOMEGAME10`, `BETA20`, `FRIENDS50`), creates `deleted_identity_tombstones`, and adds `users.identity_tombstoned BOOLEAN NOT NULL DEFAULT FALSE`.
  - Migration `0033_club_game_schedules.sql` creates `club_game_schedules` and `club_game_rsvps` with partial active indexes for Club Game Schedules (UX Delight Wave 3). `poker-serverd` runs a 60s background loop sending `CLUB_GAME_REMINDER` push notifications 15 minutes before start (to `"in"` / `"maybe"` RSVPs) and rolling over expired `"weekly"` schedules (clearing RSVPs and `reminder_sent_for_ms`).
  - Migration `0037_seed_member_launcher_co_hosts.sql` backfills existing active non-Quick-Seat club tables launched by regular `Member` accounts so `launched_by` appears in `co_host_user_ids_json` by default.
  - Migration `0038_club_nickname_edit_and_cross_uniqueness.sql` adds `idx_club_memberships_canonical_nickname` for cross-table canonical uniqueness checks, updates `resolve_unique_display_name` to reject names used as another user's `club_nickname`, scopes `propagate_user_display_name` to preserve custom per-club nicknames, and idempotently repairs any existing cross-user collisions. Club-level nickname edits use `PUT/PATCH /v1/clubs/{club_id}/members/{user_id}/nickname`.
  - Migration `0039_schedule_timezone.sql` adds `club_game_schedules.timezone TEXT NOT NULL DEFAULT 'UTC'`. Weekly rollover uses PostgreSQL `AT TIME ZONE` + `INTERVAL '7 days'` so wall-clock times stay locked across DST transitions; web invites expose `GET /game/{code}/calendar.ics` and `GET /tourney/{code}/calendar.ics` (RFC 5545).
  - Migration `0040_schedule_launched_table.sql` adds `launched_table_id` and `launched_at_ms` (with a partial active index) to `club_game_schedules`. Unlaunched one-time (`once`) schedules auto-expire **2 hours** past `scheduled_start_ms` (`ONE_TIME_EXPIRY_GRACE_MS = 7_200_000`). Launching a table with optional `schedule_id` on `POST /v1/tables/club` links the live table (`LIVE NOW` / `Join Table` for all club members, skipping premature reminders/rollover); when the table terminates (or via the 60s reconciliation tick), `once` schedules auto-archive and `weekly` schedules roll forward to next week with RSVPs cleared.
  - Migration `0041_unify_global_player_name.sql` disables `clubs.nickname_lock_enabled`, backfills `club_memberships.club_nickname` from `users.display_name` (expand-and-contract; column retained for `N-1`/`N-2`), updates `resolve_unique_display_name` to check only `users.display_name`, and updates `propagate_user_display_name` to sync global name changes to all Active/Pending club memberships. `PUT/PATCH /v1/clubs/{club_id}/members/{user_id}/nickname` returns `400 club_nicknames_removed`. Quick Seat tables are free (zero credit preflight/metering; bounded by `POKER_MAX_QUICK_SEAT_TABLES`, idle expiry, and 18+ eligibility).
  - Migration `0043_phone_otp_auth.sql` creates `phone_otp_challenges` (`phone_hmac` PK) and `phone_otp_rate_limits` (`scope_key` PK) for durable multi-instance SMS OTP challenges, `60s` per-phone resend cooldown, `3/600s` per-phone & `20/600s` per-`/64`-IP send caps, and `5`-fail `900s` per-phone lockout (`30/900s` per-`/64`-IP abuse cap).
- **Phone OTP & Twilio Environment Variables:**
  - `POKER_TWILIO_ACCOUNT_SID`, `POKER_TWILIO_AUTH_TOKEN`, and `POKER_TWILIO_FROM_NUMBER` (or `POKER_TWILIO_MESSAGING_SERVICE_SID`): enable production SMS OTP via `TwilioSmsProvider` (partial Twilio config fails closed on startup).
  - `POKER_OTP_HMAC_KEY`: optional dedicated HMAC-SHA256 key for `phone_otp_challenges` and `phone_otp_rate_limits` (defaults to a domain-separated subkey derived from `POKER_JWT_SECRET`).
  - `POKER_PHONE_ALLOWED_COUNTRY_CODES`: optional CSV allowlist of numeric ITU calling codes (empty = all valid E.164).
  - `POKER_INDIA_DLT_ENTITY_ID`, `POKER_INDIA_DLT_SENDER_ID`, `POKER_INDIA_DLT_TEMPLATE_ID`, `POKER_INDIA_DLT_TEMPLATE_TEXT`: required for `+91` SMS delivery; partial DLT config fails closed on startup, and unset DLT causes `+91` requests to fail closed (`400 phone_region_unsupported`).
  - Remote Config kill switch: `auth.providers.phone.enabled` (disables `/v1/auth/phone/*` with `503 phone_auth_not_configured` when patched `false`).
  - Prometheus metrics: `poker_phone_otp_requests_total{outcome="sent|rate_limited|invalid|failed"}` and `poker_phone_otp_verifies_total{outcome="success|invalid_code|expired|locked_out"}`.
- **Security & WAL Environment Variables (Wave 1 P0 Hardening):**
  - `POKER_WAL_KEYRING_HEX`: comma-separated `<key_id>:<64-hex>,...` entries (first entry is active sealing key; trailing entries remain readable for decryption during rotation). Takes precedence over `POKER_WAL_MASTER_KEY_HEX` + `POKER_WAL_KEY_ID`. Key bytes are zeroized on drop. **Startup fails closed in non-dev mode (`!allow_dev_login && !allow_insecure_plaintext`) when neither `POKER_WAL_KEYRING_HEX` nor `POKER_WAL_MASTER_KEY_HEX` is set.**
  - `POKER_WAL_ALLOW_PLAINTEXT_FALLBACK`: default `false` (fail-closed). Set to `true` **only** during a one-time migration from legacy plaintext `PWS6` snapshots or WAL entries while a WAL cipher is enabled; unset immediately after snapshots rotate to `PWE1` (`flyctl secrets unset --app club-poker-backend POKER_WAL_ALLOW_PLAINTEXT_FALLBACK`).
  - `POKER_TOMBSTONE_HMAC_KEY`: optional dedicated secret/64-char hex key for computing irreversible `HMAC-SHA256` digests stored in `deleted_identity_tombstones` on `DELETE /v1/users/me`. If unset, a domain-separated subkey is derived from `POKER_JWT_SECRET`.
- **Availability & Resource Envelopes (`256 MB` Fly VM):**
  - `fly.toml` currently keeps `min_machines_running = 0` (`auto_stop_machines = "suspend"`; `min_machines_running = 1` recommended before public scale to prevent cold-start and live WS/tournament-clock suspension) and caps `[http_service.concurrency]` at `hard_limit = 1500`, `soft_limit = 1000`.
  - `/ws` enforces `1000` global and `10` per-IP (IPv6 normalized to `/64`) concurrent upgrades (`429 ws_connection_limit_exceeded` before upgrade, released on socket drop), a per-socket inbound limiter (`20 msg/s`, burst `40`), bounded `TableActor` mailboxes (`1024`), and tournament lobby observer caps (`<= 2/user`, `<= 500/tournament`).
  - Behind Fly Proxy (`TlsMode::Proxy`), client IP extraction trusts strictly `Fly-Client-IP`.
  - Rate limiters: `POKER_REDEEM_RATE_LIMIT_RPM` (default `10 rpm/IP`) also covers `/tourney/{code}` and `/v1/tournaments/invite/{code}`; `/v1/stats/players/*` is limited to `15 req/min` per user; admin routes (`POST /v1/billing/promo-codes`, `PUT /v1/admin/config`) are limited to `5 req/min` per IP.
  - Club ledger PNG exports are zlib-compressed (`flate2`), capped at `200` member rows (`4600px` max height), and guarded by a `Semaphore(2)` (`503 export_busy` after `2s`).
- **Wave 2 Edge, Metrics, CORS, IAP & Admin Env Vars:**
  - `POKER_METRICS_TOKEN`: bearer token gating `GET /metrics` (fails closed `401` in non-dev mode when unset, with a startup `WARN`; always rate-limited; health probes `/health`, `/healthz`, `/readyz` stay public and exempt).
  - `POKER_CORS_ORIGINS`: comma-separated browser origin allowlist. In non-dev mode, when unset, defaults to `https://acekicker.app,https://www.acekicker.app,https://staging.acekicker.app` (plus `POKER_PUBLIC_BASE_URL` if distinct) and never falls back to `*`.
  - `POKER_STRICT_IAP_ACCOUNT_BINDING`: default `false` (for `N-1` client compatibility while still rejecting any mismatched `appAccountToken` / `obfuscatedExternalAccountId`). Set to `true` once older clients age out to reject Apple/Google receipts missing account-binding tokens.
  - `POKER_PROMO_ADMIN_SECRET`: strictly required for `POST /v1/billing/promo-codes` and `PUT /v1/admin/config` (unauthenticated `POKER_ALLOW_DEV_LOGIN` fallback removed; compared via SHA-256 constant-time digest).
  - `POKER_GOOGLE_PUBSUB_SERVICE_ACCOUNT_EMAIL`: expected Pub/Sub OIDC sender email claim (warns loudly in non-dev mode if unset).
  - Security headers (`Strict-Transport-Security`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and `Content-Security-Policy` on HTML pages) are emitted globally.
  - Remote config `PUT /v1/admin/config` enforces `https://` allowlisted hosts (`acekicker.app`, `apps.apple.com`, `play.google.com`) on `urls.*` and numeric bounds on `stats.*` prices/thresholds and `tournaments.*` caps.
  - WAL snapshots write magic `PWS8` (adding bounded `disconnect_grace_history` alongside `saved_timebanks` persistence) while remaining backward-compatible reading `PWS1`–`PWS7`.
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

### Neon PITR Backup, RPO/RTO & Restore Drill

- **Backup Mechanism:** Neon serverless Postgres continuously archives WAL segments for Point-in-Time Recovery (PITR) on `club-poker-prod` (`production` branch).
- **Targets:**
  - **RPO:** `< 5 minutes` (continuous WAL archiving across the Neon retention window).
  - **RTO:** `< 10 minutes` (branch creation + `DATABASE_URL` cutover via `flyctl secrets set`).
- **Non-Destructive Restore Drill (`scripts/neon_pitr_drill.sh`):**
  Run monthly and before major launches. The script creates an ephemeral read-only branch at `now - 15m`, verifies table schema, `_sqlx_migrations`, and core row counts under `default_transaction_read_only = on`, prints a Markdown evidence table with wall-clock RTO, and automatically deletes the temporary branch on exit without ever touching `production`:

  ```bash
  export NEON_PROJECT_ID="<club-poker-prod-project-id>"
  export NEON_API_KEY="<neon-api-key>" # or pre-authenticated via `neonctl auth`
  ./scripts/neon_pitr_drill.sh
  ```

### Neon PITR Restore Drill Evidence (20261224T012541Z)

| Metric | Value |
|---|---|
| Parent Branch | `production` (untouched) |
| Ephemeral Drill Branch | `pitr-drill-20261224T012541Z` (deleted on exit) |
| Target PITR Timestamp (UTC) | `2026-12-24T01:10:41Z` |
| Measured Wall-Clock RTO | **7s** |
| Public Tables | 66 |
| Applied Migrations (`_sqlx_migrations`) | 31 |
| `users` rows | 29 |
| `clubs` rows | 2 |
| `active_tables` rows | 46 |
| `wal_entries` rows | 392 |
| `credit_wallets` rows | 29 |
| `stats_entitlements` rows | 2 |
| Result | **PASS (read-only verification succeeded)** |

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
- Required GitHub Repository Secrets: `PROD_DATABASE_URL`, `SENTRY_AUTH_TOKEN`, `GEMINI_API_KEY` (passed via `x-goog-api-key` header, never URL query), `DIGEST_TO_EMAIL`, and `RESEND_API_KEY` (or `GMAIL_ADDRESS` + `GMAIL_APP_PASSWORD`). If `DIGEST_TO_EMAIL` is unset, the script logs a warning and skips email delivery without failing.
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
- `poker-ios/scripts/archive_testflight.sh` now automatically runs `scripts/publish_testflight_external.py` to wait for `processingState = VALID`, attach to `Dealers Beta External` (`ffa16ea2-748b-4bb8-a93d-99f396a22174`), and submit `POST /v1/betaAppReviewSubmissions`.
- If a prior upload skipped that step (e.g., `SKIP_EXTERNAL_BETA=1`), run `python3 scripts/publish_testflight_external.py --build-number <BUILD_NUMBER>` (see [RELEASE_CHECKLIST.md](./RELEASE_CHECKLIST.md)).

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

---

## 7. SLO Targets, Burn-Rate Alerts & VM Upscale Criteria

### Service-Level Objectives (SLOs) & Burn-Rate Alerts

| Signal | Target | Fast-Burn Alert (Page) | Slow-Burn Alert (Ticket) | Primary Metric / Source |
| :--- | :--- | :--- | :--- | :--- |
| HTTP 5xx error rate | `< 0.5%` (99.5% success) | `> 2%` for `5m` (`> 14x` burn) | `> 0.5%` for `6h` | `poker_http_requests_total{status_class="5xx"}` |
| Table action latency p99 | `< 250 ms` | `> 500 ms` for `5m` | `> 250 ms` for `1h` | `poker_action_latency_ms` |
| WebSocket drop rate | `< 1%` unexpected drops | `> 5%` for `5m` | `> 1%` for `1h` | `poker_ws_drops_total` / `poker_ws_connections` |
| Fly VM RAM utilization | `< 80%` steady-state | `> 85%` for `5m` | `> 80%` for `30m` | `fly-metrics.net` (memory) |
| Client crash-free sessions | `>= 99.5%` | `< 99.0%` over `1h` | `< 99.5%` over `24h` | Sentry Releases (tagged with `rc_*` flags) |

Observability notes:
- Backend `http_req` tracing spans emit `request_id`, `platform`, `app_version`, `app_build` (when valid digits), `user_id`, `table_id`, and `tournament_id` (never JWTs, query strings, raw seeds, hole cards, or secrets).
- `GET /metrics` exports bounded client distribution counter `poker_http_client_requests_total{platform,app_version}`, LLM FinOps guard counter `poker_llm_budget_rejected_total{window}`, product funnel KPI counter `poker_funnel_events_total{event,platform}` (`auth_register`, `club_created`, `club_joined`, `table_created`, `quick_seat_joined`, `tournament_registered`, `stats_trial_started`, `stats_pro_unlocked` across `android|ios|web|unknown`), and anti-collusion signal counter `poker_anti_collusion_signals_total{signal}` (`same_subnet`, `same_device`).
- Backend Sentry scope tags active Remote Config state via `rc_tournaments`, `rc_stats`, `rc_opponent_hud`, `rc_quick_seat`, and `rc_maintenance` (`"true"` / `"false"`).

### Fly VM RAM/CPU Upscale Criteria

Current baseline in `fly.toml`: **`256 MB` RAM / `1 vCPU` (`shared-cpu-1x`)**, `min_machines_running = 0` (`auto_stop_machines = "suspend"`).

Scale up (first `min_machines_running = 1` before public launch, then `512 MB` / `1024 MB` or additional vCPU) when any of the following persist:
- Steady-state memory exceeds `80%` (`~205 MB` on a `256 MB` VM) or swap thrashing / OOM restarts occur.
- `poker_ws_connections` approaches `>= 500` concurrent sockets on a single machine.
- `poker_action_latency_ms` p99 exceeds `250 ms` or tournament tick lag rises during peak tables.
- Cold-start suspension (`min_machines_running = 0`) disrupts active WebSockets or tournament clocks.

---

## 8. FinOps Unit-Cost Tracking

Track monthly and per-DAU / per-table-hour spend across the 4 primary cost centers:

| Cost Center | Primary Driver | Controls / Env Vars |
| :--- | :--- | :--- |
| **Fly.io** | Machine RAM/vCPU hours, egress bandwidth | Baseline `256 MB` / `1 vCPU`, `min_machines_running = 0` in testing, HTTP compression, bounded WS concurrency |
| **Neon Postgres** | Compute hours, storage, PITR retention | Keep Grafana auto-refresh `Off`, batched writes, lean pool sizing |
| **Sentry** | Event volume, attachments | `traces_sample_rate = 0.0`, `send_default_pii = false`, `ERROR`-only tracing forwarder (`WARN` as breadcrumbs) |
| **Gemini LLM (Quick Seat)** | Outbound `generateContent` call count | `POKER_LLM_DAILY_CALL_CAP` (default `2000`), `POKER_LLM_MONTHLY_CALL_CAP` (default `30000`), value `0` = kill-switch; `3s` connect timeout; monitor `poker_llm_budget_rejected_total{window}` |

---

## 9. Blameless Postmortem Template

Copy into an internal incident doc within 48 hours of any SEV-1 / SEV-2 event:

```markdown
# Incident Postmortem: <Short Title>

- **Date / Duration (UTC):** YYYY-MM-DD HH:MM–HH:MM
- **Severity:** SEV-1 / SEV-2
- **Impact:** Affected users, tables/tournaments, SLOs breached (5xx / p99 / WS / crash-free)
- **Active Flags / Release:** App version/build, Fly release, `rc_*` Sentry tags

## Timeline (UTC)
- HH:MM — Signal detected (alert / Sentry / probe / user report)
- HH:MM — Mitigation applied (rollback / RC flag flip / `POKER_LLM_*_CALL_CAP=0`)
- HH:MM — Recovery verified (`synthetic_probe.py --env prod --readonly`, metrics normalized)

## Root Cause & Contributing Factors
- Technical root cause (focus on systems, not individuals)
- Gaps in tests, alerts, or guardrails that allowed it to reach prod

## Action Items
| Owner | Action | Type (Prevent / Detect / Mitigate) | Due Date |
| :--- | :--- | :--- | :--- |
| @owner | Add regression test / update `AGENTS.md` rule / tune alert | Prevent | YYYY-MM-DD |
```
