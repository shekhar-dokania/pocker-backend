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
