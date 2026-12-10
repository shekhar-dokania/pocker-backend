-- Module 06 (poker-clubs): Invite-only clubs, RBAC memberships, invite links, templates, announcements

CREATE TABLE IF NOT EXISTS clubs (
    club_id               BIGINT PRIMARY KEY,
    name                  TEXT NOT NULL,
    owner_id              BIGINT NOT NULL REFERENCES users(user_id),
    nickname_lock_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    guardrails_json       JSONB NOT NULL,
    created_at_secs       BIGINT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_clubs_owner ON clubs(owner_id);

CREATE TABLE IF NOT EXISTS club_memberships (
    club_id               BIGINT NOT NULL REFERENCES clubs(club_id) ON DELETE CASCADE,
    user_id               BIGINT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    role                  TEXT NOT NULL, -- 'Owner' | 'Manager' | 'Member'
    club_nickname         TEXT NOT NULL,
    nickname_locked       BOOLEAN NOT NULL DEFAULT FALSE,
    admin_alias_note      TEXT,
    status                TEXT NOT NULL, -- 'Pending' | 'Active' | 'Banned'
    manager_perms_json    JSONB,
    joined_at_secs        BIGINT NOT NULL,
    PRIMARY KEY (club_id, user_id)
);

CREATE INDEX IF NOT EXISTS idx_club_memberships_user ON club_memberships(user_id, status);

CREATE TABLE IF NOT EXISTS club_invites (
    invite_id             BIGSERIAL PRIMARY KEY,
    club_id               BIGINT NOT NULL REFERENCES clubs(club_id) ON DELETE CASCADE,
    club_code             TEXT NOT NULL UNIQUE,
    approval_mode         TEXT NOT NULL, -- 'ApprovalQueue' | 'AutoApproveSingleUse' | 'AutoApproveTimed'
    expires_at_secs       BIGINT,
    max_uses              INTEGER,
    uses_count            INTEGER NOT NULL DEFAULT 0,
    revoked               BOOLEAN NOT NULL DEFAULT FALSE,
    created_by_user_id    BIGINT NOT NULL REFERENCES users(user_id),
    created_at_secs       BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS club_templates (
    template_id           BIGSERIAL PRIMARY KEY,
    club_id               BIGINT NOT NULL REFERENCES clubs(club_id) ON DELETE CASCADE,
    name                  TEXT NOT NULL,
    tier                  TEXT NOT NULL, -- 'Standard' | 'Pro'
    config_json           JSONB NOT NULL,
    created_at_secs       BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS club_announcements (
    announcement_id       BIGSERIAL PRIMARY KEY,
    club_id               BIGINT NOT NULL REFERENCES clubs(club_id) ON DELETE CASCADE,
    author_user_id        BIGINT NOT NULL REFERENCES users(user_id),
    message               TEXT NOT NULL,
    pinned                BOOLEAN NOT NULL DEFAULT TRUE,
    created_at_secs       BIGINT NOT NULL
);
