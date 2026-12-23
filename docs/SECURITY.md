# Security Invariants & Threat Remediation Register

Living tracker for Ace Kicker backend security controls and threat-model remediations. Operational env vars and migration playbooks live in [RUNBOOKS.md](./RUNBOOKS.md).

## Wave 1 — P0 Critical Remediations (Backend)

| ID | Control / Vulnerability | Status | Key Code & Migration |
|---|---|---|---|
| `SEC-01` | Tournament free-chip top-up bypass | Remediated | `http_api.rs` (`400 tournament_topup_forbidden`), `poker-core/src/engine.rs` (`StackGrantSource::TournamentInternal` gate on `ApplyStackGrant`), `poker-wal/src/codec.rs` (tag `7` legacy external / tag `25` explicit source) |
| `SEC-02` | WS `ApproveBuyIn` unchecked minting & tournament floor overrides | Remediated | `actor.rs` (`lookup_pending_chip_request` required, DB-derived `player_id`/`amount`, blocks `ApproveBuyIn`/`AdjustStack`/`BombPot` on tournaments, validates `seat < max_seats` & `BombPot.ante`), `http_api.rs` (`update_table_rules` & `terminate_table` return `400 tournament_table_managed`) |
| `SEC-03` | Cash `max_buyin` TOCTOU race, overflow panic & `grant_id` collision | Remediated | `poker-core/src/engine.rs` (atomic `checked_add` + `max_buyin` check in `ApplyStackGrant`; `checked_add` in `flush_between_hands`), server-side disjoint `GrantId` namespaces (`0xA000` reload approval, `0xB000` HTTP top-up, `0xC000` tournament, `0xD000` Quick Seat bot) |
| `SEC-04` | Cross-club tournament `start_now` IDOR | Remediated | `tournament.rs` (`expected_club_id: Option<u64>` enforced in `start_tournament_internal`, passed as `Some(club_id)` from `start_now`) |
| `SEC-05` | Pre-signature JWT stack-overflow crash DoS | Remediated | `poker-auth/src/jwt.rs` (HMAC-SHA256 verified before JSON decode/parse; header `<= 512 B`, payload `<= 8192 B`, `MAX_JSON_DEPTH = 16`) |
| `SEC-06` | Facebook unverified email account takeover | Remediated | `poker-infra/src/providers.rs` (Facebook OIDC & Graph always force `email_verified = false`), `poker-pg/src/auth_repo.rs` (auto-link restricted to `google`/`apple`) |
| `SEC-07` | Hardcoded active prod promo codes & unenforced remote config gate | Remediated | `migrations/0032_security_p0_hardening.sql` (deactivates `HOMEGAME10`, `BETA20`, `FRIENDS50`), `http_api.rs` & `remote_config.rs` (`403 promo_redemption_disabled`) |
| `SEC-08` | Delete-and-recreate starter credit / promo / 7-day trial farming | Remediated | `migrations/0032_security_p0_hardening.sql` (`deleted_identity_tombstones`, `users.identity_tombstoned`), `auth_repo.rs` (keyed HMAC-SHA256 tombstone on delete + re-create check), blocks starter credits, promo redemptions, and Stats Pro trial grants |
| `SEC-09` | WAL/DB seed exposure, silent plaintext downgrade & nonce truncation | Remediated | `poker-wal/src/{crypto,recovery}.rs` (fail-closed unless `POKER_WAL_ALLOW_PLAINTEXT_FALLBACK=true`, 96-bit `/dev/urandom` nonces, `zeroize` key drop), `wal_repo.rs` & `nats_wal.rs` (entry sealing with AAD `(table_id, wal_seq)`, `POKER_WAL_KEYRING_HEX` rotation), `actor.rs` (`scrub_superseded_entries`), `history_repo.rs` (strips `server_seed`/`final_seed`) |
| `SEC-10` | Inverted simultaneous-bust tournament ranking | Remediated | `poker-core/src/engine.rs` (sorts busted ascending by `starting_stack`), `tournament.rs` (records `bust_table_id`, `bust_hand_id`, `bust_starting_stack`; TDA exact-tie prize splits conserving exact chips) |
| `SEC-11` | `256 MB` Fly VM OOM DoS (`/ws` flood & uncompressed PNG) | Remediated | `fly.toml` (`hard_limit = 1500`, `soft_limit = 1000`), `http_api.rs` (RAII `WsConnectionLimiter`: `1000` global / `10` per-IP + `Semaphore(2)` around PNG export), `poker-ledger/src/export.rs` (zlib compression via `flate2`, `200`-row / `4600px` cap) |

## Security Environment Variables

- `POKER_WAL_KEYRING_HEX` — comma-separated `<key_id>:<64-hex>,...` rotation ring (first entry active).
- `POKER_WAL_MASTER_KEY_HEX` / `POKER_WAL_KEY_ID` — single-key fallback when `POKER_WAL_KEYRING_HEX` is unset.
- `POKER_WAL_ALLOW_PLAINTEXT_FALLBACK` — default `false`; one-time migration escape hatch only.
- `POKER_TOMBSTONE_HMAC_KEY` — optional dedicated HMAC key for `deleted_identity_tombstones` (falls back to subkey derived from `POKER_JWT_SECRET`).

## Notes & Follow-Ups

- `POKER_WAL_MASTER_KEY_HEX` / `POKER_WAL_KEYRING_HEX` logs an `ERROR` when absent in non-dev mode; making it a hard startup abort is recommended once all environments have keys provisioned.
- `InMemoryAuthService` does not implement account deletion; tombstone persistence lives in `PgAuthRepo` + `deleted_identity_tombstones`.
- `SEC-10` bust metadata (`bust_table_id`, `bust_hand_id`, `bust_starting_stack`) is tracked in-memory on `TournamentEntryRecord`; persisting those 3 columns across server restarts is a clean follow-up migration.
