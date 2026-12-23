-- Smart in-app notification lifecycle metadata, action-required classification, and partial lookup indexes.

ALTER TABLE user_notifications
    ADD COLUMN IF NOT EXISTS resolved_at_secs BIGINT,
    ADD COLUMN IF NOT EXISTS resolution_label TEXT,
    ADD COLUMN IF NOT EXISTS action_required BOOLEAN NOT NULL DEFAULT FALSE;

UPDATE user_notifications
SET action_required = TRUE
WHERE kind IN (
    'CLUB_JOIN_REQUEST',
    'TOURNAMENT_ENTRY_REQUEST',
    'TABLE_BUYIN_REQUEST',
    'LOW_HOSTING_CREDITS'
);

CREATE INDEX IF NOT EXISTS idx_user_notifications_club_kind
    ON user_notifications (club_id, kind)
    WHERE is_read = FALSE;

CREATE INDEX IF NOT EXISTS idx_user_notifications_table_kind
    ON user_notifications (table_id, kind)
    WHERE is_read = FALSE;
