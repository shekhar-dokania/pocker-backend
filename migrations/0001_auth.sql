-- Module 05 (poker-auth): Users, OIDC/Phone bindings, refresh tokens, deep links, moderation, grievances

CREATE TABLE IF NOT EXISTS users (
    user_id               BIGINT PRIMARY KEY,
    display_name          TEXT NOT NULL,
    age_verified_18_plus  BOOLEAN NOT NULL DEFAULT FALSE,
    age_verified_at_secs  BIGINT,
    globally_suspended    BOOLEAN NOT NULL DEFAULT FALSE,
    created_at_secs       BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS auth_bindings (
    id                    BIGSERIAL PRIMARY KEY,
    user_id               BIGINT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    provider              TEXT NOT NULL, -- 'phone_e164' | 'google' | 'apple'
    provider_subject      TEXT NOT NULL,
    dlt_entity_id         TEXT,
    dlt_template_id       TEXT,
    created_at_secs       BIGINT NOT NULL,
    UNIQUE (provider, provider_subject)
);

CREATE INDEX IF NOT EXISTS idx_auth_bindings_user ON auth_bindings(user_id);

CREATE TABLE IF NOT EXISTS refresh_tokens (
    token_hash            BYTEA PRIMARY KEY,
    user_id               BIGINT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    session_id            TEXT NOT NULL,
    expires_at_secs       BIGINT NOT NULL,
    revoked               BOOLEAN NOT NULL DEFAULT FALSE,
    replaced_by_hash      BYTEA
);

CREATE INDEX IF NOT EXISTS idx_refresh_tokens_session ON refresh_tokens(user_id, session_id);

CREATE TABLE IF NOT EXISTS deep_link_intents (
    token                 TEXT PRIMARY KEY,
    target_kind           TEXT NOT NULL, -- 'club' | 'table'
    target_code           TEXT NOT NULL,
    expires_at_secs       BIGINT NOT NULL,
    consumed_by_user_id   BIGINT,
    consumed_at_secs      BIGINT
);

CREATE TABLE IF NOT EXISTS user_blocks (
    blocker_user_id       BIGINT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    blocked_user_id       BIGINT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    created_at_secs       BIGINT NOT NULL,
    PRIMARY KEY (blocker_user_id, blocked_user_id)
);

CREATE TABLE IF NOT EXISTS abuse_reports (
    report_id             BIGSERIAL PRIMARY KEY,
    reporter_user_id      BIGINT NOT NULL REFERENCES users(user_id),
    target_user_id        BIGINT NOT NULL REFERENCES users(user_id),
    table_id              BIGINT,
    category              TEXT NOT NULL,
    details               TEXT NOT NULL,
    status                TEXT NOT NULL DEFAULT 'Open',
    created_at_secs       BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS grievance_tickets (
    ticket_id             BIGSERIAL PRIMARY KEY,
    user_id               BIGINT NOT NULL REFERENCES users(user_id),
    category              TEXT NOT NULL,
    subject               TEXT NOT NULL,
    description           TEXT NOT NULL,
    status                TEXT NOT NULL DEFAULT 'Submitted',
    ack_deadline_secs     BIGINT NOT NULL,
    resolve_deadline_secs BIGINT NOT NULL,
    created_at_secs       BIGINT NOT NULL,
    resolved_at_secs      BIGINT
);
