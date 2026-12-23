-- Shareable invite codes and guest-access flag for Club Tournaments.

ALTER TABLE club_tournaments
    ADD COLUMN IF NOT EXISTS invite_code TEXT;

ALTER TABLE club_tournaments
    ADD COLUMN IF NOT EXISTS allow_guest_link BOOLEAN NOT NULL DEFAULT TRUE;

UPDATE club_tournaments
SET invite_code = upper(translate(substr(md5(id::text || '-' || club_id::text || '-' || created_at_ms::text), 1, 8), '01OI', '89XY'))
WHERE invite_code IS NULL OR invite_code = '';

ALTER TABLE club_tournaments
    ALTER COLUMN invite_code SET NOT NULL;

CREATE UNIQUE INDEX IF NOT EXISTS idx_club_tournaments_invite_code
    ON club_tournaments (invite_code);
