-- Module 05: Durable PostgreSQL phone OTP challenges and sliding-window rate limits / lockouts.
-- Zero raw phone numbers or plaintext OTP codes are stored in OTP tables; rows are keyed by
-- keyed HMAC-SHA256 digests (`phone_hmac`, `ip_hmac`).

CREATE TABLE IF NOT EXISTS phone_otp_challenges (
    phone_hmac       TEXT PRIMARY KEY,
    challenge_id     TEXT NOT NULL,
    code_hmac        BYTEA NOT NULL,
    created_at_secs  BIGINT NOT NULL,
    expires_at_secs  BIGINT NOT NULL,
    consumed_at_secs BIGINT
);

CREATE INDEX IF NOT EXISTS idx_phone_otp_challenges_expires
    ON phone_otp_challenges (expires_at_secs);

CREATE TABLE IF NOT EXISTS phone_otp_rate_limits (
    scope_key              TEXT PRIMARY KEY,
    send_timestamps_secs   BIGINT[] NOT NULL DEFAULT '{}',
    last_send_at_secs      BIGINT,
    failed_timestamps_secs BIGINT[] NOT NULL DEFAULT '{}',
    locked_until_secs      BIGINT,
    updated_at_secs        BIGINT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_phone_otp_rate_limits_updated
    ON phone_otp_rate_limits (updated_at_secs);
