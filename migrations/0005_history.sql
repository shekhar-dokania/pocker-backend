-- Module 09 (poker-history): Authoritative hand records, participant indexing, bookmarks, public share links

CREATE TABLE IF NOT EXISTS hand_records (
    hand_id               BIGINT PRIMARY KEY,
    table_id              BIGINT NOT NULL,
    club_id               BIGINT,
    timestamp_ms          BIGINT NOT NULL,
    variant               TEXT NOT NULL, -- 'Nlh' | 'Plo4'
    small_blind           BIGINT NOT NULL,
    big_blind             BIGINT NOT NULL,
    total_pot             BIGINT NOT NULL,
    is_double_board       BOOLEAN NOT NULL DEFAULT FALSE,
    is_run_it_twice       BOOLEAN NOT NULL DEFAULT FALSE,
    went_to_showdown      BOOLEAN NOT NULL DEFAULT FALSE,
    has_rabbit_hunt       BOOLEAN NOT NULL DEFAULT FALSE,
    record_json           JSONB NOT NULL,
    created_at_ms         BIGINT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_hand_records_table ON hand_records(table_id, hand_id DESC);
CREATE INDEX IF NOT EXISTS idx_hand_records_club ON hand_records(club_id, timestamp_ms DESC);

CREATE TABLE IF NOT EXISTS hand_participants (
    hand_id               BIGINT NOT NULL REFERENCES hand_records(hand_id) ON DELETE CASCADE,
    user_id               BIGINT NOT NULL,
    seat                  SMALLINT NOT NULL,
    net_delta             BIGINT NOT NULL,
    PRIMARY KEY (hand_id, user_id)
);

CREATE INDEX IF NOT EXISTS idx_hand_participants_user
    ON hand_participants(user_id, hand_id DESC);

CREATE TABLE IF NOT EXISTS hand_bookmarks (
    user_id               BIGINT NOT NULL,
    hand_id               BIGINT NOT NULL REFERENCES hand_records(hand_id) ON DELETE CASCADE,
    created_at_ms         BIGINT NOT NULL,
    PRIMARY KEY (user_id, hand_id)
);

CREATE TABLE IF NOT EXISTS hand_share_links (
    slug                  TEXT PRIMARY KEY,
    hand_id               BIGINT NOT NULL REFERENCES hand_records(hand_id) ON DELETE CASCADE,
    sharer_user_id        BIGINT NOT NULL,
    replay_json           JSONB NOT NULL,
    created_at_ms         BIGINT NOT NULL
);
