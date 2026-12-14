-- Normalize existing player display names, club nicknames, and table ledger names:
-- 1. Replace separator characters (., _, -, +, /, \) with spaces.
-- 2. Strip remaining non-alphanumeric characters.
-- 3. Collapse spaces and apply INITCAP; fall back to 'River Shark' if empty.
-- Preserves 'Deleted User' and 'Player #<id>' placeholders.

UPDATE users
SET display_name = COALESCE(
    NULLIF(
        LEFT(
            INITCAP(
                TRIM(
                    REGEXP_REPLACE(
                        REGEXP_REPLACE(
                            REGEXP_REPLACE(display_name, '[.,_+/\\-]+', ' ', 'g'),
                            '[^[:alnum:] ]+',
                            '',
                            'g'
                        ),
                        '\s+',
                        ' ',
                        'g'
                    )
                )
            ),
            32
        ),
        ''
    ),
    'River Shark'
)
WHERE display_name !~ '^Player #[0-9]+$'
  AND display_name <> 'Deleted User';

UPDATE club_memberships
SET club_nickname = COALESCE(
    NULLIF(
        LEFT(
            INITCAP(
                TRIM(
                    REGEXP_REPLACE(
                        REGEXP_REPLACE(
                            REGEXP_REPLACE(club_nickname, '[.,_+/\\-]+', ' ', 'g'),
                            '[^[:alnum:] ]+',
                            '',
                            'g'
                        ),
                        '\s+',
                        ' ',
                        'g'
                    )
                )
            ),
            32
        ),
        ''
    ),
    'River Shark'
)
WHERE club_nickname !~ '^Player #[0-9]+$'
  AND club_nickname <> 'Deleted User';

UPDATE table_ledger_entries
SET display_name = COALESCE(
    NULLIF(
        LEFT(
            INITCAP(
                TRIM(
                    REGEXP_REPLACE(
                        REGEXP_REPLACE(
                            REGEXP_REPLACE(display_name, '[.,_+/\\-]+', ' ', 'g'),
                            '[^[:alnum:] ]+',
                            '',
                            'g'
                        ),
                        '\s+',
                        ' ',
                        'g'
                    )
                )
            ),
            32
        ),
        ''
    ),
    'River Shark'
)
WHERE display_name !~ '^Player #[0-9]+$'
  AND display_name <> 'Deleted User'
  AND display_name <> '';
