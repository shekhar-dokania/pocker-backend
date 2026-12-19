-- Propagate users.display_name changes automatically to denormalized tables
-- (club_memberships.club_nickname where unlocked, and table_ledger_sessions.display_name).

CREATE OR REPLACE FUNCTION propagate_user_display_name()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = public
AS $$
BEGIN
    UPDATE club_memberships
    SET club_nickname = NEW.display_name
    WHERE user_id = NEW.user_id
      AND nickname_locked = FALSE
      AND club_nickname IS DISTINCT FROM NEW.display_name;

    UPDATE table_ledger_sessions
    SET display_name = NEW.display_name
    WHERE user_id = NEW.user_id
      AND display_name IS DISTINCT FROM NEW.display_name;

    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_users_propagate_display_name ON users;

CREATE TRIGGER trg_users_propagate_display_name
AFTER UPDATE OF display_name ON users
FOR EACH ROW
WHEN (NEW.display_name IS DISTINCT FROM OLD.display_name)
EXECUTE FUNCTION propagate_user_display_name();

-- One-time backfill so any previously renamed users sync immediately.
UPDATE club_memberships m
SET club_nickname = u.display_name
FROM users u
WHERE m.user_id = u.user_id
  AND m.nickname_locked = FALSE
  AND m.club_nickname IS DISTINCT FROM u.display_name;

UPDATE table_ledger_sessions s
SET display_name = u.display_name
FROM users u
WHERE s.user_id = u.user_id
  AND s.display_name IS DISTINCT FROM u.display_name;
