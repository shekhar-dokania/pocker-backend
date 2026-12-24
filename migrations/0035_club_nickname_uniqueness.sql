-- Global canonical uniqueness on users.display_name AND club-scoped uniqueness on
-- club_memberships.club_nickname (blocking cross-user global display_name impersonation),
-- unified 24-character limit, reserved-name guard, 30-day rename cooldown columns,
-- and GDPR SEC-25 preservation ('Deleted User' excluded from unique partial indexes).

ALTER TABLE users
    ADD COLUMN IF NOT EXISTS last_display_name_change_at_secs BIGINT;

ALTER TABLE users
    ADD COLUMN IF NOT EXISTS free_rename_available BOOLEAN NOT NULL DEFAULT FALSE;

-- Canonical comparison key aligned character-for-character with Rust
-- `poker_auth::canonical_player_name_key`.
CREATE OR REPLACE FUNCTION canonical_name_key(p_raw TEXT)
RETURNS TEXT
LANGUAGE sql
IMMUTABLE
STRICT
PARALLEL SAFE
AS $$
    SELECT regexp_replace(
        lower(
            translate(
                regexp_replace(
                    p_raw,
                    E'[\\u200B\\u200C\\u200D\\uFEFF\\u00AD\\u2060\\u034F\\u180E\\u202A-\\u202E\\u2066-\\u2069]+',
                    '',
                    'g'
                ),
                'АВЕКМНОРСТХІЈЅҮаеорсухіјѕѵкΑΒΕΖΗΙΚΜΝΟΡΤΥΧαοεικνρτυıłŁß０１２３４５６７８９ＡＢＣＤＥＦＧＨＩＪＫＬＭＮＯＰＱＲＳＴＵＶＷＸＹＺａｂｃｄｅｆｇｈｉｊｋｌｍｎｏｐｑｒｓｔｕｖｗｘｙｚ',
                'abekmhopctxijsyaeopcyxijsvkabezhikmnoptyxaoeikvptuills0123456789abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyz'
            )
        ),
        '[^[:alnum:]]+',
        '',
        'g'
    );
$$;

CREATE OR REPLACE FUNCTION is_reserved_name_key(p_key TEXT)
RETURNS BOOLEAN
LANGUAGE sql
IMMUTABLE
STRICT
PARALLEL SAFE
AS $$
    SELECT p_key = ANY (ARRAY[
        'admin',
        'administrator',
        'moderator',
        'mod',
        'support',
        'staff',
        'acekicker',
        'acekickerapp',
        'dealer',
        'floor',
        'system',
        'bot',
        'guest',
        'host',
        'owner',
        'manager',
        'official',
        'deleteduser',
        'clubpoker',
        'security',
        'helpdesk'
    ])
    OR p_key LIKE 'acekicker%'
    OR p_key LIKE 'official%';
$$;

CREATE OR REPLACE FUNCTION resolve_unique_display_name(
    p_user_id BIGINT,
    p_desired TEXT
)
RETURNS TEXT
LANGUAGE plpgsql
SET search_path = public
AS $$
DECLARE
    v_base TEXT;
    v_candidate TEXT;
    v_key TEXT;
    v_n INT := 2;
    v_suffix TEXT;
    v_taken BOOLEAN;
BEGIN
    v_base := btrim(
        regexp_replace(
            COALESCE(p_desired, ''),
            E'[\\u200B\\u200C\\u200D\\uFEFF\\u00AD\\u2060\\u034F\\u180E\\u202A-\\u202E\\u2066-\\u2069]+',
            '',
            'g'
        )
    );
    v_key := canonical_name_key(v_base);
    IF v_key = '' OR is_reserved_name_key(v_key) THEN
        v_base := 'Player';
    END IF;
    v_base := left(v_base, 24);
    v_candidate := v_base;

    LOOP
        v_key := canonical_name_key(v_candidate);
        IF v_key = '' OR is_reserved_name_key(v_key) THEN
            v_taken := TRUE;
        ELSE
            SELECT EXISTS (
                SELECT 1
                FROM users u
                WHERE u.user_id <> p_user_id
                  AND canonical_name_key(u.display_name) <> ''
                  AND canonical_name_key(u.display_name) <> 'deleteduser'
                  AND canonical_name_key(u.display_name) = v_key
            ) INTO v_taken;
        END IF;

        IF NOT v_taken THEN
            RETURN v_candidate;
        END IF;

        IF v_n > 9999 THEN
            RETURN left('Player ' || p_user_id::TEXT, 24);
        END IF;

        v_suffix := ' ' || v_n::TEXT;
        v_candidate := btrim(left(v_base, 24 - length(v_suffix))) || v_suffix;
        v_n := v_n + 1;
    END LOOP;
END;
$$;

CREATE OR REPLACE FUNCTION resolve_unique_club_nickname(
    p_club_id BIGINT,
    p_user_id BIGINT,
    p_desired TEXT
)
RETURNS TEXT
LANGUAGE plpgsql
SET search_path = public
AS $$
DECLARE
    v_base TEXT;
    v_candidate TEXT;
    v_key TEXT;
    v_n INT := 2;
    v_suffix TEXT;
    v_taken BOOLEAN;
BEGIN
    v_base := btrim(
        regexp_replace(
            COALESCE(p_desired, ''),
            E'[\\u200B\\u200C\\u200D\\uFEFF\\u00AD\\u2060\\u034F\\u180E\\u202A-\\u202E\\u2066-\\u2069]+',
            '',
            'g'
        )
    );
    v_key := canonical_name_key(v_base);
    IF v_key = '' OR is_reserved_name_key(v_key) THEN
        v_base := 'Player';
    END IF;
    v_base := left(v_base, 24);
    v_candidate := v_base;

    LOOP
        v_key := canonical_name_key(v_candidate);
        IF v_key = '' OR is_reserved_name_key(v_key) THEN
            v_taken := TRUE;
        ELSE
            SELECT (
                EXISTS (
                    SELECT 1
                    FROM club_memberships m
                    WHERE m.club_id = p_club_id
                      AND m.user_id <> p_user_id
                      AND m.status IN ('Active', 'Pending')
                      AND canonical_name_key(m.club_nickname) <> ''
                      AND canonical_name_key(m.club_nickname) <> 'deleteduser'
                      AND canonical_name_key(m.club_nickname) = v_key
                )
                OR EXISTS (
                    SELECT 1
                    FROM users u
                    WHERE u.user_id <> p_user_id
                      AND canonical_name_key(u.display_name) <> ''
                      AND canonical_name_key(u.display_name) <> 'deleteduser'
                      AND canonical_name_key(u.display_name) = v_key
                )
            ) INTO v_taken;
        END IF;

        IF NOT v_taken THEN
            RETURN v_candidate;
        END IF;

        IF v_n > 9999 THEN
            RETURN left('Player ' || p_user_id::TEXT, 24);
        END IF;

        v_suffix := ' ' || v_n::TEXT;
        v_candidate := btrim(left(v_base, 24 - length(v_suffix))) || v_suffix;
        v_n := v_n + 1;
    END LOOP;
END;
$$;

-- Replace trigger function from 0022 BEFORE backfilling users so global display_name edits
-- auto-disambiguate per club instead of colliding on club_memberships unique index.
CREATE OR REPLACE FUNCTION propagate_user_display_name()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = public
AS $$
DECLARE
    rec RECORD;
    v_nick TEXT;
BEGIN
    IF canonical_name_key(COALESCE(NEW.display_name, '')) <> 'deleteduser' THEN
        FOR rec IN
            SELECT club_id
            FROM club_memberships
            WHERE user_id = NEW.user_id
              AND nickname_locked = FALSE
              AND status IN ('Active', 'Pending')
        LOOP
            v_nick := resolve_unique_club_nickname(rec.club_id, NEW.user_id, NEW.display_name);
            UPDATE club_memberships
            SET club_nickname = v_nick
            WHERE club_id = rec.club_id
              AND user_id = NEW.user_id
              AND club_nickname IS DISTINCT FROM v_nick;
        END LOOP;
    END IF;

    UPDATE table_ledger_sessions
    SET display_name = NEW.display_name
    WHERE user_id = NEW.user_id
      AND display_name IS DISTINCT FROM NEW.display_name;

    RETURN NEW;
END;
$$;

-- One-time idempotent backfill for users.display_name:
-- Keep earliest created user unchanged; auto-disambiguate duplicates or >24-char names
-- and grant affected accounts a one-time free rename.
DO $$
DECLARE
    r RECORD;
    v_new_name TEXT;
BEGIN
    FOR r IN
        SELECT user_id, display_name
        FROM (
            SELECT
                user_id,
                display_name,
                ROW_NUMBER() OVER (
                    PARTITION BY canonical_name_key(display_name)
                    ORDER BY created_at_secs ASC, user_id ASC
                ) AS rn
            FROM users
            WHERE canonical_name_key(display_name) <> ''
              AND canonical_name_key(display_name) <> 'deleteduser'
        ) dupes
        WHERE rn > 1
           OR length(display_name) > 24
        ORDER BY user_id ASC
    LOOP
        v_new_name := resolve_unique_display_name(r.user_id, r.display_name);
        IF v_new_name IS DISTINCT FROM r.display_name THEN
            UPDATE users
            SET display_name = v_new_name,
                free_rename_available = TRUE
            WHERE user_id = r.user_id;
        END IF;
    END LOOP;
END;
$$;

DROP INDEX IF EXISTS idx_users_unique_display_name;
CREATE UNIQUE INDEX IF NOT EXISTS idx_users_unique_display_name
    ON users (canonical_name_key(display_name))
    WHERE canonical_name_key(display_name) <> ''
      AND canonical_name_key(display_name) <> 'deleteduser';

-- One-time idempotent backfill for club_memberships.club_nickname (dedupe within club and
-- against any other user's global display_name).
DO $$
DECLARE
    r RECORD;
    v_new_nick TEXT;
BEGIN
    FOR r IN
        SELECT club_id, user_id, club_nickname
        FROM (
            SELECT
                m.club_id,
                m.user_id,
                m.club_nickname,
                ROW_NUMBER() OVER (
                    PARTITION BY m.club_id, canonical_name_key(m.club_nickname)
                    ORDER BY m.joined_at_secs ASC, m.user_id ASC
                ) AS rn,
                EXISTS (
                    SELECT 1
                    FROM users u
                    WHERE u.user_id <> m.user_id
                      AND canonical_name_key(u.display_name) <> ''
                      AND canonical_name_key(u.display_name) <> 'deleteduser'
                      AND canonical_name_key(u.display_name) = canonical_name_key(m.club_nickname)
                ) AS clashes_global
            FROM club_memberships m
            WHERE m.status IN ('Active', 'Pending')
              AND canonical_name_key(m.club_nickname) <> ''
              AND canonical_name_key(m.club_nickname) <> 'deleteduser'
        ) dupes
        WHERE rn > 1
           OR clashes_global
           OR length(club_nickname) > 24
        ORDER BY club_id ASC, user_id ASC
    LOOP
        v_new_nick := resolve_unique_club_nickname(r.club_id, r.user_id, r.club_nickname);
        IF v_new_nick IS DISTINCT FROM r.club_nickname THEN
            UPDATE club_memberships
            SET club_nickname = v_new_nick
            WHERE club_id = r.club_id AND user_id = r.user_id;
        END IF;
    END LOOP;
END;
$$;

DROP INDEX IF EXISTS idx_club_memberships_unique_nickname;
CREATE UNIQUE INDEX IF NOT EXISTS idx_club_memberships_unique_nickname
    ON club_memberships (club_id, canonical_name_key(club_nickname))
    WHERE status IN ('Active', 'Pending')
      AND canonical_name_key(club_nickname) <> ''
      AND canonical_name_key(club_nickname) <> 'deleteduser';
