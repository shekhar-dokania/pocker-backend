-- Module 07 (poker-ledger): Zero-fiat virtual chip periods, auto-approve limits, session accounting, audit trail

CREATE TABLE IF NOT EXISTS ledger_periods (
    period_id             BIGINT NOT NULL,
    club_id               BIGINT NOT NULL REFERENCES clubs(club_id) ON DELETE CASCADE,
    status                TEXT NOT NULL, -- 'Active' | 'Archived'
    opened_at_ms          BIGINT NOT NULL,
    closed_at_ms          BIGINT,
    retain_until_ms       BIGINT,
    summary_json          JSONB,
    PRIMARY KEY (club_id, period_id)
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_ledger_one_active_period
    ON ledger_periods(club_id) WHERE status = 'Active';

CREATE TABLE IF NOT EXISTS member_chip_limits (
    club_id               BIGINT NOT NULL REFERENCES clubs(club_id) ON DELETE CASCADE,
    user_id               BIGINT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    limit_scope           TEXT NOT NULL, -- 'PerTable' | 'PerSession'
    auto_approve_limit    BIGINT,
    updated_at_ms         BIGINT NOT NULL,
    PRIMARY KEY (club_id, user_id)
);

CREATE TABLE IF NOT EXISTS chip_requests (
    transfer_id           BIGINT PRIMARY KEY,
    club_id               BIGINT NOT NULL REFERENCES clubs(club_id) ON DELETE CASCADE,
    period_id             BIGINT NOT NULL,
    table_id              BIGINT NOT NULL,
    session_id            BIGINT NOT NULL,
    user_id               BIGINT NOT NULL REFERENCES users(user_id),
    amount                BIGINT NOT NULL CHECK (amount > 0),
    status                TEXT NOT NULL, -- 'PendingApproval' | 'Approved' | 'Rejected'
    decided_by_user_id    BIGINT,
    requested_at_ms       BIGINT NOT NULL,
    decided_at_ms         BIGINT
);

CREATE INDEX IF NOT EXISTS idx_chip_requests_club_status
    ON chip_requests(club_id, status);

CREATE TABLE IF NOT EXISTS session_chip_records (
    transfer_id           BIGINT NOT NULL UNIQUE,
    club_id               BIGINT NOT NULL REFERENCES clubs(club_id) ON DELETE CASCADE,
    period_id             BIGINT NOT NULL,
    table_id              BIGINT NOT NULL,
    session_id            BIGINT NOT NULL,
    user_id               BIGINT NOT NULL REFERENCES users(user_id),
    chips_in              BIGINT NOT NULL CHECK (chips_in >= 0),
    chips_out             BIGINT NOT NULL CHECK (chips_out >= 0),
    net_delta             BIGINT NOT NULL,
    hands_played          INTEGER NOT NULL DEFAULT 0,
    closed_at_ms          BIGINT NOT NULL,
    PRIMARY KEY (table_id, session_id, user_id)
);

CREATE TABLE IF NOT EXISTS stack_adjustments (
    transfer_id           BIGINT PRIMARY KEY,
    club_id               BIGINT NOT NULL REFERENCES clubs(club_id) ON DELETE CASCADE,
    period_id             BIGINT NOT NULL,
    table_id              BIGINT NOT NULL,
    session_id            BIGINT NOT NULL,
    target_user_id        BIGINT NOT NULL REFERENCES users(user_id),
    actor_user_id         BIGINT NOT NULL REFERENCES users(user_id),
    delta_chips           BIGINT NOT NULL CHECK (delta_chips <> 0),
    reason                TEXT NOT NULL,
    public_notice         TEXT NOT NULL,
    adjusted_at_ms        BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS manual_adjustments (
    adjustment_id         BIGSERIAL PRIMARY KEY,
    transfer_id           BIGINT NOT NULL UNIQUE,
    club_id               BIGINT NOT NULL REFERENCES clubs(club_id) ON DELETE CASCADE,
    period_id             BIGINT NOT NULL,
    target_user_id        BIGINT NOT NULL REFERENCES users(user_id),
    actor_user_id         BIGINT NOT NULL REFERENCES users(user_id),
    delta_chips           BIGINT NOT NULL CHECK (delta_chips <> 0),
    reason                TEXT NOT NULL,
    created_at_ms         BIGINT NOT NULL
);
