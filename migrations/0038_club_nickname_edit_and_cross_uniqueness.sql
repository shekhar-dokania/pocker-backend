-- Cross-table canonical uniqueness between users.display_name and
-- club_memberships.club_nickname, partial expression index for O(log N)
-- cross-table lookups, preserve custom club nicknames on global rename,
-- and idempotently repair any existing cross-user collisions.

-- 1. Partial expression index for cross-table canonical nickname checks.
CREATE INDEX IF NOT EXISTS idx_club_memberships_canonical_nickname
    ON club_memberships (canonical_name_key(club_nickname))
    WHERE status IN ('Active', 'Pending')
      AND canonical_name_key(club_nickname) <> ''
      AND canonical_name_key(club_nickname) <> 'deleteduser';

-- 2. Update resolve_unique_display_name so newly allocated/sanitized global
--    display names never collide with EITHER another user's users.display_name
--    OR another user's active/pending club_memberships.club_nickname.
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
            SELECT (
                EXISTS (
                    SELECT 1
                    FROM users u
                    WHERE u.user_id <> p_user_id
                      AND canonical_name_key(u.display_name) <> ''
                      AND canonical_name_key(u.display_name) <> 'deleteduser'
                      AND canonical_name_key(u.display_name) = v_key
                )
                OR EXISTS (
                    SELECT 1
                    FROM club_memberships m
                    WHERE m.user_id <> p_user_id
                      AND m.status IN ('Active', 'Pending')
                      AND canonical_name_key(m.club_nickname) <> ''
                      AND canonical_name_key(m.club_nickname) <> 'deleteduser'
                      AND canonical_name_key(m.club_nickname) = v_key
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

-- 3. Update propagate_user_display_name so global display_name edits only
--    sync into club_memberships rows that still matched OLD.display_name
--    (preserving intentional per-club custom nicknames).
CREATE OR REPLACE FUNCTION propagate_user_display_name()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = public
AS $$
DECLARE
    rec RECORD;
    v_nick TEXT;
    v_old_key TEXT;
BEGIN
    IF canonical_name_key(COALESCE(NEW.display_name, '')) <> 'deleteduser' THEN
        v_old_key := canonical_name_key(COALESCE(OLD.display_name, ''));
        FOR rec IN
            SELECT club_id
            FROM club_memberships
            WHERE user_id = NEW.user_id
              AND nickname_locked = FALSE
              AND status IN ('Active', 'Pending')
              AND canonical_name_key(club_nickname) = v_old_key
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

-- 4. One-time idempotent repair: disambiguate any active/pending club_nickname
--    that collides canonically with another user's global users.display_name.
DO $$
DECLARE
    r RECORD;
    v_new_nick TEXT;
BEGIN
    FOR r IN
        SELECT m.club_id, m.user_id, m.club_nickname
        FROM club_memberships m
        WHERE m.status IN ('Active', 'Pending')
          AND canonical_name_key(m.club_nickname) <> ''
          AND canonical_name_key(m.club_nickname) <> 'deleteduser'
          AND EXISTS (
              SELECT 1
              FROM users u
              WHERE u.user_id <> m.user_id
                AND canonical_name_key(u.display_name) <> ''
                AND canonical_name_key(u.display_name) <> 'deleteduser'
                AND canonical_name_key(u.display_name) = canonical_name_key(m.club_nickname)
          )
        ORDER BY m.club_id ASC, m.user_id ASC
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
