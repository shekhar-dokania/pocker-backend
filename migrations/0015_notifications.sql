-- User notifications inbox, per-user notification preferences, and APNs/FCM device push tokens.

CREATE TABLE IF NOT EXISTS user_notifications (
    notification_id BIGSERIAL PRIMARY KEY,
    user_id BIGINT NOT NULL,
    kind TEXT NOT NULL,
    club_id BIGINT,
    table_id BIGINT,
    title TEXT NOT NULL,
    body TEXT NOT NULL,
    payload_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    is_read BOOLEAN NOT NULL DEFAULT FALSE,
    created_at_secs BIGINT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_user_notifications_user_created
    ON user_notifications (user_id, created_at_secs DESC, notification_id DESC);

CREATE INDEX IF NOT EXISTS idx_user_notifications_user_unread
    ON user_notifications (user_id)
    WHERE is_read = FALSE;

CREATE TABLE IF NOT EXISTS user_notification_prefs (
    user_id BIGINT PRIMARY KEY,
    club_table_started BOOLEAN NOT NULL DEFAULT TRUE,
    club_join_requests BOOLEAN NOT NULL DEFAULT TRUE,
    membership_updates BOOLEAN NOT NULL DEFAULT TRUE,
    ledger_updates BOOLEAN NOT NULL DEFAULT TRUE,
    table_alerts BOOLEAN NOT NULL DEFAULT TRUE,
    muted_club_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
    updated_at_secs BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS user_device_tokens (
    id BIGSERIAL PRIMARY KEY,
    user_id BIGINT NOT NULL,
    platform TEXT NOT NULL,
    token TEXT NOT NULL UNIQUE,
    apns_environment TEXT NOT NULL DEFAULT 'production',
    updated_at_secs BIGINT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_user_device_tokens_user
    ON user_device_tokens (user_id);
