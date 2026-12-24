# Ace Kicker Backend — Engineering Rules (`AGENTS.md`)

Applies to all work under `poker-backend` (Rust / Axum / Postgres / Fly.io `256 MB` / `1 vCPU`).

## 1. Architecture & Concurrency
- **No locks across `.await`:** Never hold `Mutex`/`RwLock` guards across `.await`, Postgres queries, or network calls.
- **Keep modules focused:** Avoid growing single files past `~1,000 LOC`; decompose by responsibility.
- **Bounded async pipelines:** Use bounded `mpsc::channel` queues and `Semaphore` caps (e.g., push fanout, PNG export).
- **Transactional integrity:** Use `FOR UPDATE` row locking inside Postgres transactions for credits, joins, entitlements, and billing.
- **Server-authoritative economy:** Never trust client-supplied `grant_id`, `player_id`/`amount` on approval, `issued_at_secs`, or UI-only Remote Config flags.

## 2. Security & Privacy Invariants
- **Tenant & mode guards:** Always verify `rec.club_id == club_id` on club/tournament routes and reject cash-only mutations (`topup`, WS `ApproveBuyIn`/`AdjustStack`/`BombPot`, `update_table_rules`, `terminate_table`) when `tournament_mode || tournament_id.is_some()`.
- **Verify before parse:** Verify cryptographic signatures (e.g., JWT HMAC) before parsing untrusted JSON, with strict size and recursion-depth caps.
- **Attested identity & erasure:** Never infer `email_verified = true` from unattested social providers (e.g., Facebook). Persist keyed HMAC identity tombstones on `DELETE /v1/users/me` and anonymize/erase PII.
- **CSPRNG only:** Use OS CSPRNG (`fill_random_bytes` / `ChaCha20Rng`) with rejection sampling for room codes, guest invite codes, and seat draws — never `xorshift64` or deterministic hashes.
- **WAL & seed confidentiality:** Fail closed when WAL cipher is enabled (plaintext fallback requires explicit opt-in), encrypt `wal_entries` with 96-bit CSPRNG nonces, call `scrub_superseded_entries`, and never expose hidden hole cards or raw seeds.
- **Secrets & prod safety:** Never print, log, or commit secrets (`POKER_PROMO_ADMIN_SECRET`, `POKER_WAL_MASTER_KEY_HEX`, DB passwords, tokens). Never seed fake data into production Neon Postgres.

## 3. Performance & Right-Sized Fly VM (Current Baseline: `256 MB` / `1 vCPU`)
- Treat `256 MB` / `1 vCPU` as the current baseline, not a hard cap — keep allocations lean, and proactively recommend upscaling RAM/CPU when `/metrics` data (memory headroom, deal latency, tournament tick lag) shows players would benefit.
- Batch Postgres writes via `UNNEST`; eliminate N+1 write loops.
- Bound global/per-IP WS upgrades, `fly.toml` concurrency limits, IPv6 `/64`-keyed rate-limit maps, tournament observers, and PNG render height/concurrency.
- Set explicit timeouts on all outbound HTTP/TLS calls.
- **Disk hygiene:** Check free disk space and avoid unnecessary local Rust `--release` builds.

## 4. Product Quality, Compliance & Club Pool Privacy
- User-facing copy must strictly use `Play Chips`, `Virtual Chip Win Rate`, `BB/100`, `Prizes`, `Chips In`/`Chips Out`/`Net Delta`, `No Cash Value`, `Club Pool`. Never emit forbidden real-money/restricted terms (`rake`, `real money`, `cashout`, `payout`, `settlement`, `withdraw`, `deposit`, `agent`, `union`).
- Club Pool settings/totals are strictly Owner/Manager-only; gate club ledgers/leaderboards on `authorize_view_club_ledger`.
- **Product craft & outcomes:** Design APIs for zero dead-end journeys (return deep-link IDs, accurate pending counts, auto-resolved notifications, actionable error messages), enforce progressive form constraints server-side, instrument funnel metrics for new features, and ensure instant server-verified entitlement unlocks.

## 5. Quality & Verification Gates
- Ship targeted regression tests with every fix (including exploit regressions and tie/race tests).
- Register every new `migrations/NNNN_*.sql` file in `crates/poker-pg/src/pool.rs` (`EmbeddedMigrations`), verified by `embedded_migrations_matches_migrations_directory`.
- Maintain `0` drift across `contracts/v1/` wire contract goldens (Rust/Kotlin/Swift).
- Run `cargo test` on affected crates, `wal_replay_fuzz` for engine/WAL changes, `cargo check --bin poker-serverd`, and the compliance copy linter (`0` violations).
- After any approved prod deploy, run `synthetic_probe.py --env prod --readonly` (`5/5 PASS`).

## 6. Documentation-as-Code (Same-Turn Mandatory)
Update only the docs impacted by your change in the same turn — concise and verified:
- Env vars, migrations, limits, recovery flags -> `docs/RUNBOOKS.md`
- Security fixes & invariants -> `docs/SECURITY.md`
- Architecture/actors/schemas -> `docs/ARCHITECTURE.md`
- OAuth/social provider setup -> `docs/SOCIAL_AUTH_SETUP.md`
- Pre-release gates -> `docs/RELEASE_CHECKLIST.md`

## 7. Technical & Product Observability, Backward Compatibility & FinOps
- **Technical Observability:** Emit structured logs with `request_id`, `table_id`, `tournament_id`, `user_id`, `app_version`, and `platform` (never JWTs, query strings, raw seeds, hole cards, or secrets). Track Four Golden Signals (latency, traffic, errors, saturation) + player SLIs on private `/metrics`, correlate Sentry errors with Remote Config flag variants, and define burn-rate alerts/rollback steps in `docs/RUNBOOKS.md`.
- **Product Observability:** Instrument privacy-safe funnel, adoption, and business KPIs (TTFV `< 60s`, invite->register->club-join, trial->Pro, push-tap->action, active tables, tournament completion, `X-App-Version`/`X-App-Platform` distribution).
- **Backward Compatibility & Non-Disruptive Evolution (`N / N-1 / N-2`):** Keep HTTP JSON, Protobuf v3 tags (never renumber/reuse), WS events, Remote Config keys, and feature semantics (notifications, ledger, tournaments, stats) additive and non-disruptive for at least the last 2 live Android/iOS releases. Verify mixed-version cross-platform table sanity, use expand-and-contract DB migrations, keep Neon PITR backups with periodic restore drills (RPO/RTO), and test both `true`/`false` states of every flag (with owner & expiry).
- **Supply chain & FinOps:** Run `cargo audit`/`cargo deny` + CI secret scanning, keep secrets in vaults only, compress HTTP payloads, track cost per DAU/table-hour (Fly, Neon, Gemini LLM, Sentry), and cap LLM/egress spend.
- Pair deploys with staged/canary checks, clean WAL recovery logs, `synthetic_probe.py --env prod --readonly`, and blameless postmortems feeding prevention rules back into `AGENTS.md`.

## 8. Release & Communication Discipline
- Never commit, push, or deploy without explicit user request.
- Before asking the user for input, briefly state current context/status and what the decision is about.
