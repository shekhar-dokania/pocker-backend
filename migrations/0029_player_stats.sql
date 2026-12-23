-- Stage 1: Player & Opponent Stats ("Table Intel & Smart HUD")
-- Play Chips analytics only (No Cash Value).
-- scope_kind supports 'global_self' (scope_id = 0), 'club' (scope_id = club_id),
-- and future cross-club scopes without schema migrations.

CREATE TABLE IF NOT EXISTS player_stat_buckets (
    scope_kind                TEXT NOT NULL CHECK (length(scope_kind) > 0),
    scope_id                  BIGINT NOT NULL,
    user_id                   BIGINT NOT NULL,
    variant                   TEXT NOT NULL CHECK (length(variant) > 0),
    format                    TEXT NOT NULL CHECK (length(format) > 0),
    position_bucket           TEXT NOT NULL CHECK (length(position_bucket) > 0),
    stack_bucket              TEXT NOT NULL CHECK (length(stack_bucket) > 0),
    hands_dealt               BIGINT NOT NULL DEFAULT 0,
    vpip_cnt                  BIGINT NOT NULL DEFAULT 0,
    pfr_cnt                   BIGINT NOT NULL DEFAULT 0,
    threebet_cnt              BIGINT NOT NULL DEFAULT 0,
    threebet_opp              BIGINT NOT NULL DEFAULT 0,
    fold_to_3bet_cnt          BIGINT NOT NULL DEFAULT 0,
    fold_to_3bet_opp          BIGINT NOT NULL DEFAULT 0,
    fourbet_cnt               BIGINT NOT NULL DEFAULT 0,
    fourbet_opp               BIGINT NOT NULL DEFAULT 0,
    limp_cnt                  BIGINT NOT NULL DEFAULT 0,
    limp_opp                  BIGINT NOT NULL DEFAULT 0,
    limp_fold_cnt             BIGINT NOT NULL DEFAULT 0,
    ats_cnt                   BIGINT NOT NULL DEFAULT 0,
    ats_opp                   BIGINT NOT NULL DEFAULT 0,
    fold_bb_vs_steal_cnt      BIGINT NOT NULL DEFAULT 0,
    fold_bb_vs_steal_opp      BIGINT NOT NULL DEFAULT 0,
    squeeze_cnt               BIGINT NOT NULL DEFAULT 0,
    squeeze_opp               BIGINT NOT NULL DEFAULT 0,
    straddle_cnt              BIGINT NOT NULL DEFAULT 0,
    saw_flop_cnt              BIGINT NOT NULL DEFAULT 0,
    cbet_flop_cnt             BIGINT NOT NULL DEFAULT 0,
    cbet_flop_opp             BIGINT NOT NULL DEFAULT 0,
    fold_cbet_flop_cnt        BIGINT NOT NULL DEFAULT 0,
    fold_cbet_flop_opp        BIGINT NOT NULL DEFAULT 0,
    xr_flop_cnt               BIGINT NOT NULL DEFAULT 0,
    xr_flop_opp               BIGINT NOT NULL DEFAULT 0,
    turn_barrel_cnt           BIGINT NOT NULL DEFAULT 0,
    turn_barrel_opp           BIGINT NOT NULL DEFAULT 0,
    fold_turn_barrel_cnt      BIGINT NOT NULL DEFAULT 0,
    fold_turn_barrel_opp      BIGINT NOT NULL DEFAULT 0,
    river_bet_cnt             BIGINT NOT NULL DEFAULT 0,
    river_bet_opp             BIGINT NOT NULL DEFAULT 0,
    fold_river_bet_cnt        BIGINT NOT NULL DEFAULT 0,
    fold_river_bet_opp        BIGINT NOT NULL DEFAULT 0,
    donk_flop_cnt             BIGINT NOT NULL DEFAULT 0,
    donk_flop_opp             BIGINT NOT NULL DEFAULT 0,
    postflop_bets_raises      BIGINT NOT NULL DEFAULT 0,
    postflop_calls            BIGINT NOT NULL DEFAULT 0,
    postflop_folds            BIGINT NOT NULL DEFAULT 0,
    wtsd_cnt                  BIGINT NOT NULL DEFAULT 0,
    wsd_cnt                   BIGINT NOT NULL DEFAULT 0,
    wwsf_cnt                  BIGINT NOT NULL DEFAULT 0,
    river_showdown_bluffs     BIGINT NOT NULL DEFAULT 0,
    river_showdown_total      BIGINT NOT NULL DEFAULT 0,
    bet_size_small_cnt        BIGINT NOT NULL DEFAULT 0,
    bet_size_med_cnt          BIGINT NOT NULL DEFAULT 0,
    bet_size_large_cnt        BIGINT NOT NULL DEFAULT 0,
    bet_size_overbet_cnt      BIGINT NOT NULL DEFAULT 0,
    rit_offered_cnt           BIGINT NOT NULL DEFAULT 0,
    rit_accepted_cnt          BIGINT NOT NULL DEFAULT 0,
    total_bb_won_x100         BIGINT NOT NULL DEFAULT 0,
    showdown_bb_won_x100      BIGINT NOT NULL DEFAULT 0,
    non_showdown_bb_won_x100  BIGINT NOT NULL DEFAULT 0,
    updated_at_ms             BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (scope_kind, scope_id, user_id, variant, format, position_bucket, stack_bucket)
);

CREATE INDEX IF NOT EXISTS idx_player_stat_buckets_lookup
    ON player_stat_buckets(scope_kind, scope_id, user_id, variant);

CREATE TABLE IF NOT EXISTS h2h_stat_buckets (
    scope_kind                TEXT NOT NULL CHECK (length(scope_kind) > 0),
    scope_id                  BIGINT NOT NULL,
    hero_user_id              BIGINT NOT NULL,
    villain_user_id           BIGINT NOT NULL,
    variant                   TEXT NOT NULL CHECK (length(variant) > 0),
    hands_together            BIGINT NOT NULL DEFAULT 0,
    hero_net_chips            BIGINT NOT NULL DEFAULT 0,
    hero_net_bb_x100          BIGINT NOT NULL DEFAULT 0,
    biggest_pot_won           BIGINT NOT NULL DEFAULT 0,
    biggest_pot_lost          BIGINT NOT NULL DEFAULT 0,
    hero_3bet_vs_cnt          BIGINT NOT NULL DEFAULT 0,
    hero_3bet_vs_opp          BIGINT NOT NULL DEFAULT 0,
    hero_cbet_win_cnt         BIGINT NOT NULL DEFAULT 0,
    hero_cbet_opp             BIGINT NOT NULL DEFAULT 0,
    villain_showdown_bluffs   BIGINT NOT NULL DEFAULT 0,
    villain_showdown_total    BIGINT NOT NULL DEFAULT 0,
    updated_at_ms             BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (scope_kind, scope_id, hero_user_id, villain_user_id, variant)
);

CREATE TABLE IF NOT EXISTS player_showdown_samples (
    sample_id                 BIGSERIAL PRIMARY KEY,
    hand_id                   BIGINT NOT NULL,
    table_id                  BIGINT NOT NULL,
    club_id                   BIGINT,
    user_id                   BIGINT NOT NULL,
    variant                   TEXT NOT NULL,
    hole_cards_json           JSONB NOT NULL,
    board_cards_json          JSONB NOT NULL,
    hand_category             TEXT NOT NULL,
    net_delta                 BIGINT NOT NULL,
    pot_size                  BIGINT NOT NULL,
    timestamp_ms              BIGINT NOT NULL,
    UNIQUE (hand_id, user_id)
);

CREATE INDEX IF NOT EXISTS idx_player_showdown_samples_user_club
    ON player_showdown_samples(user_id, club_id, timestamp_ms DESC);

CREATE TABLE IF NOT EXISTS player_notes (
    owner_user_id             BIGINT NOT NULL,
    target_user_id            BIGINT NOT NULL,
    color_tag                 TEXT NOT NULL DEFAULT 'none',
    note_text                 TEXT NOT NULL DEFAULT '' CHECK (char_length(note_text) <= 280),
    updated_at_ms             BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (owner_user_id, target_user_id)
);

CREATE TABLE IF NOT EXISTS stats_entitlements (
    user_id                   BIGINT PRIMARY KEY,
    tier                      TEXT NOT NULL DEFAULT 'free'
                              CHECK (tier IN ('free', 'trial', 'credit_pass', 'apple_sub', 'google_sub')),
    trial_started_at_secs     BIGINT,
    trial_used                BOOLEAN NOT NULL DEFAULT FALSE,
    pass_expires_at_secs      BIGINT,
    sub_provider              TEXT,
    sub_product_id            TEXT,
    sub_original_tx_id        TEXT,
    sub_expires_at_secs       BIGINT,
    sub_status                TEXT,
    updated_at_secs           BIGINT NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS stats_ingested_hands (
    hand_id                   BIGINT PRIMARY KEY,
    ingested_at_ms            BIGINT NOT NULL
);
