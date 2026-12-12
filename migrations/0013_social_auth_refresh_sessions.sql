-- Module 05 extension: social auth metadata, refresh-token family rotation, and revoked sessions

ALTER TABLE auth_bindings
    ADD COLUMN IF NOT EXISTS email TEXT,
    ADD COLUMN IF NOT EXISTS is_private_relay BOOLEAN NOT NULL DEFAULT FALSE;

ALTER TABLE refresh_tokens
    ADD COLUMN IF NOT EXISTS used BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS provider TEXT,
    ADD COLUMN IF NOT EXISTS created_at_secs BIGINT NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS used_at_secs BIGINT,
    ADD COLUMN IF NOT EXISTS revoked_at_secs BIGINT;

CREATE INDEX IF NOT EXISTS idx_refresh_tokens_sid
    ON refresh_tokens(session_id);

CREATE TABLE IF NOT EXISTS revoked_sessions (
    session_id      TEXT PRIMARY KEY,
    user_id         BIGINT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    revoked_at_secs BIGINT NOT NULL,
    reason          TEXT NOT NULL DEFAULT 'logout'
);

CREATE INDEX IF NOT EXISTS idx_revoked_sessions_user
    ON revoked_sessions(user_id);
