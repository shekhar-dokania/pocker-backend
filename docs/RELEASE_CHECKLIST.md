# Release Checklist (Backend, iOS & Android)

Verify changes on physical devices first, commit & push cleanly (skip IDE dirty files), then follow the steps below in order.

---

## 1. Backend (`poker-backend`)

If backend code or migrations changed:
```bash
cd ~/workspace/poker-backend
cargo test -p poker-auth -p poker-wal -p poker-core -p poker-ledger -p poker-infra -p poker-history
cargo test -p poker-pg --lib
python3 scripts/lint_compliance_copy.py --repo backend
flyctl deploy --config fly.toml --remote-only
curl -sS -i https://acekicker.app/healthz
```

Before promoting a release with security/WAL changes, verify `POKER_WAL_KEYRING_HEX` (or `POKER_WAL_MASTER_KEY_HEX`) is configured in Fly secrets, `POKER_WAL_ALLOW_PLAINTEXT_FALLBACK` is unset/`false` after migration, and migration `0032_security_p0_hardening.sql` applied cleanly (see [SECURITY.md](./SECURITY.md) and [RUNBOOKS.md](./RUNBOOKS.md)).

If deep-link routes or certs changed, also verify:
```bash
curl -sS -i https://acekicker.app/.well-known/apple-app-site-association
curl -sS -i https://acekicker.app/.well-known/assetlinks.json
```

---

## 2. iOS TestFlight (`poker-ios`)

Requires `~/.appstoreconnect/clubpoker_asc.env` (`ASC_KEY_ID`, `ASC_ISSUER_ID`, `ASC_KEY_PATH`).

```bash
cd ~/workspace/poker-ios
APP_STORE_RELEASE=1 BUILD_NUMBER=<NEXT_BUILD_NUMBER> ./scripts/archive_testflight.sh
rm -rf ./build/TestFlight
```

### External TestFlight Group (Automated)
`scripts/archive_testflight.sh` now automatically invokes `scripts/publish_testflight_external.py` after upload to:
1. Poll App Store Connect until the build reaches `processingState = VALID`.
2. Attach it to **`Dealers Beta External`** (`ffa16ea2-748b-4bb8-a93d-99f396a22174`, `POST /v1/betaGroups/.../relationships/builds`).
3. Submit it for Beta App Review (`POST /v1/betaAppReviewSubmissions`).
4. Print `internalBuildState`, `externalBuildState`, and `betaReviewState`.

To opt out for an internal-only upload, pass `SKIP_EXTERNAL_BETA=1`. To attach an already-uploaded build manually, run `python3 scripts/publish_testflight_external.py --build-number <BUILD_NUMBER>`.

---

## 3. Android Google Play (`poker-android`)

1. Bump `versionCode` (+1) and `versionName` in `app/build.gradle.kts`, then commit and push.
2. Run unit tests:
   ```bash
   cd ~/workspace/poker-android
   ./gradlew :app:testDebugUnitTest --console=plain
   ```
3. Build release AAB and upload to Closed Testing (`alpha`):
   ```bash
   BUILD_TYPE=release TRACK=alpha ./scripts/release_play.sh
   ```

*(For promoting from Closed Testing → Production on Google Play, Google requires the closed testing opt-in period — 20 testers for 14 days — plus store listing, content rating, and app content review.)*

---

## 4. Post-Release Smoke Check

- Open a shared hand link (`/h/...`), table invite (`/t/...`), and club invite (`/join/...`) on both iOS and Android.
- Verify no new crashes/hangs spike in Sentry.
- Glance at [Grafana CEO Scorecard](https://pinkpiano1301.grafana.net/d/acekicker-ceo-scorecard/ace-kicker-e28094-ceo-scorecard) (manual refresh; keep auto-refresh `Off`).
