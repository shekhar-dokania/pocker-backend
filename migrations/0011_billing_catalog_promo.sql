-- Module 08 extension: Promo/Voucher codes, redemptions, receipt SKU persistence, and ledger history indexing

ALTER TABLE iap_receipts
    ADD COLUMN IF NOT EXISTS product_sku TEXT;

CREATE INDEX IF NOT EXISTS idx_credit_ledger_owner_entry
    ON credit_ledger_entries(owner_id, entry_id DESC);

CREATE TABLE IF NOT EXISTS promo_codes (
    code              TEXT PRIMARY KEY,
    amount_centi      BIGINT NOT NULL CHECK (amount_centi > 0),
    max_redemptions   INTEGER CHECK (max_redemptions IS NULL OR max_redemptions > 0),
    redemption_count  INTEGER NOT NULL DEFAULT 0 CHECK (redemption_count >= 0),
    expires_at_secs   BIGINT,
    active            BOOLEAN NOT NULL DEFAULT TRUE,
    description       TEXT NOT NULL DEFAULT '',
    created_at_secs   BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS promo_redemptions (
    id                BIGSERIAL PRIMARY KEY,
    code              TEXT NOT NULL REFERENCES promo_codes(code) ON DELETE CASCADE,
    owner_id          TEXT NOT NULL REFERENCES credit_wallets(owner_id) ON DELETE CASCADE,
    amount_centi      BIGINT NOT NULL CHECK (amount_centi > 0),
    redeemed_at_secs  BIGINT NOT NULL,
    UNIQUE (code, owner_id)
);

CREATE INDEX IF NOT EXISTS idx_promo_redemptions_owner
    ON promo_redemptions(owner_id, redeemed_at_secs DESC);

-- Pre-seeded beta/friend voucher codes (idempotent)
INSERT INTO promo_codes (code, amount_centi, max_redemptions, expires_at_secs, active, description, created_at_secs)
VALUES
    ('HOMEGAME10', 1000, NULL, NULL, TRUE, 'Beta home game starter voucher (10.00 Credits)', 1700000000),
    ('BETA20',     2000, NULL, NULL, TRUE, 'Beta tester voucher (20.00 Credits)', 1700000000),
    ('FRIENDS50',  5000, NULL, NULL, TRUE, 'Friends & host beta voucher (50.00 Credits)', 1700000000)
ON CONFLICT (code) DO NOTHING;

-- Idempotent backfill of starter grant ledger entries for pre-existing wallets
INSERT INTO credit_ledger_entries (owner_id, delta_centi, balance_after_centi, reason, idempotency_key, created_at_secs)
SELECT
    w.owner_id,
    400,
    GREATEST(w.balance_centi, 400),
    'Starter credit grant',
    'starter:' || w.owner_id,
    w.updated_at_secs
FROM credit_wallets w
WHERE w.starter_granted = TRUE
ON CONFLICT (idempotency_key) DO NOTHING;
