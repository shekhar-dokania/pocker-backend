-- Module 08 (poker-billing): Stake-independent Hosting Credits, Shared Owner Wallet, IAP idempotency

CREATE TABLE IF NOT EXISTS credit_wallets (
    owner_id              TEXT PRIMARY KEY,
    balance_centi         BIGINT NOT NULL DEFAULT 0 CHECK (balance_centi >= 0),
    starter_granted       BOOLEAN NOT NULL DEFAULT FALSE,
    delinquent            BOOLEAN NOT NULL DEFAULT FALSE,
    updated_at_secs       BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS credit_ledger_entries (
    entry_id              BIGSERIAL PRIMARY KEY,
    owner_id              TEXT NOT NULL REFERENCES credit_wallets(owner_id) ON DELETE CASCADE,
    delta_centi           BIGINT NOT NULL,
    balance_after_centi   BIGINT NOT NULL CHECK (balance_after_centi >= 0),
    reason                TEXT NOT NULL,
    idempotency_key       TEXT NOT NULL UNIQUE,
    created_at_secs       BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS iap_receipts (
    provider              TEXT NOT NULL, -- 'Apple' | 'GooglePlay' | 'Web' | 'StarterGrant' | 'Promo'
    external_tx_id        TEXT NOT NULL,
    owner_id              TEXT NOT NULL REFERENCES credit_wallets(owner_id),
    amount_centi          BIGINT NOT NULL CHECK (amount_centi > 0),
    status                TEXT NOT NULL DEFAULT 'Granted', -- 'Granted' | 'Revoked'
    created_at_secs       BIGINT NOT NULL,
    PRIMARY KEY (provider, external_tx_id)
);

CREATE TABLE IF NOT EXISTS billing_tables (
    table_id              TEXT PRIMARY KEY,
    owner_id              TEXT NOT NULL REFERENCES credit_wallets(owner_id),
    launched_by           TEXT NOT NULL,
    club_id               TEXT,
    tier                  TEXT NOT NULL, -- 'Standard' | 'Pro'
    region                TEXT,
    status                TEXT NOT NULL, -- 'PendingFirstHand' | 'Active' | 'PausedZeroBalance' | 'PausedIdle' | 'Closed'
    paused_at_secs        BIGINT,
    last_warning_kind     TEXT,
    created_at_secs       BIGINT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_billing_tables_owner_status
    ON billing_tables(owner_id, status);

CREATE TABLE IF NOT EXISTS billing_tick_charges (
    table_id              TEXT NOT NULL REFERENCES billing_tables(table_id) ON DELETE CASCADE,
    tick_index            BIGINT NOT NULL,
    owner_id              TEXT NOT NULL,
    launched_by           TEXT NOT NULL,
    club_id               TEXT,
    charged_centi         BIGINT NOT NULL CHECK (charged_centi >= 0),
    charged_at_secs       BIGINT NOT NULL,
    PRIMARY KEY (table_id, tick_index)
);

CREATE TABLE IF NOT EXISTS manager_spend_caps (
    club_id               TEXT NOT NULL,
    manager_id            TEXT NOT NULL,
    daily_cap_centi       BIGINT,
    per_table_cap_centi   BIGINT,
    PRIMARY KEY (club_id, manager_id)
);

CREATE TABLE IF NOT EXISTS manager_spend_usage (
    club_id               TEXT NOT NULL,
    manager_id            TEXT NOT NULL,
    day_bucket            BIGINT NOT NULL,
    spent_centi           BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (club_id, manager_id, day_bucket)
);
