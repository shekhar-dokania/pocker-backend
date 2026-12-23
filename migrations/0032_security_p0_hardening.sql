-- Security P0 hardening (SEC-07, SEC-08)
-- Idempotent migration executed automatically on boot when POKER_RUN_MIGRATIONS=true.

-- SEC-07: Deactivate pre-seeded beta/friend promo codes in production.
-- Dev/sandbox environments should explicitly re-activate or seed their own codes.
UPDATE promo_codes
SET active = FALSE
WHERE code IN ('HOMEGAME10', 'BETA20', 'FRIENDS50');

-- SEC-08: Keyed HMAC tombstones for deleted auth identities so delete-and-recreate
-- cannot farm starter Hosting Credits, promo redemptions, or 7-day Stats Pro trials.
CREATE TABLE IF NOT EXISTS deleted_identity_tombstones (
    identity_hmac TEXT PRIMARY KEY,
    deleted_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

ALTER TABLE users
    ADD COLUMN IF NOT EXISTS identity_tombstoned BOOLEAN NOT NULL DEFAULT FALSE;
