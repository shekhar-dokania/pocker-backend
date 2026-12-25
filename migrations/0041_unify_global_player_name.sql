-- Unify player identity to a single global users.display_name (expand-and-contract:
-- keeps club_memberships.club_nickname column in sync for N-1 / N-2 compatibility).

-- 1. Disable club nickname locks and backfill club_memberships.club_nickname from users.display_name.
UPDATE clubs
SET nickname_lock_enabled = FALSE
WHERE nickname_lock_enabled = TRUE;

UPDATE club_memberships m
SET club_nickname = btrim(u.display_name),
    nickname_locked = FALSE
FROM users u
WHERE u.user_id = m.user_id
  AND m.status IN ('Active', 'Pending')
  AND NULLIF(btrim(COALESCE(u.display_name, '')), '') IS NOT NULL
  AND (
      m.club_nickname IS DISTINCT FROM btrim(u.display_name)
      OR m.nickname_locked = TRUE
  );

-- 2. Simplify resolve_unique_display_name to check uniqueness strictly against users.display_name.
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

-- 3. Unconditionally propagate global users.display_name edits to all Active/Pending club rows
--    and table_ledger_sessions so every club always reflects the player's single global name.
CREATE OR REPLACE FUNCTION propagate_user_display_name()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = public
AS $$
BEGIN
    IF canonical_name_key(COALESCE(NEW.display_name, '')) <> 'deleteduser' THEN
        UPDATE club_memberships
        SET club_nickname = btrim(NEW.display_name),
            nickname_locked = FALSE
        WHERE user_id = NEW.user_id
          AND status IN ('Active', 'Pending')
          AND (
              club_nickname IS DISTINCT FROM btrim(NEW.display_name)
              OR nickname_locked = TRUE
          );
    END IF;

    UPDATE table_ledger_sessions
    SET display_name = NEW.display_name
    WHERE user_id = NEW.user_id
      AND display_name IS DISTINCT FROM NEW.display_name;

    RETURN NEW;
END;
$$;

-- 4. Mirror global users.display_name when resolve_unique_club_nickname is called.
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
    v_global TEXT;
BEGIN
    SELECT NULLIF(btrim(COALESCE(u.display_name, '')), '')
      INTO v_global
      FROM users u
     WHERE u.user_id = p_user_id;

    IF v_global IS NOT NULL THEN
        RETURN left(v_global, 24);
    END IF;

    RETURN left(
        COALESCE(
            NULLIF(btrim(COALESCE(p_desired, '')), ''),
            'Player'
        ),
        24
    );
END;
$$;
