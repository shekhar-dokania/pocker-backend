-- Add optional preset avatar identifier to users table.
ALTER TABLE users
    ADD COLUMN IF NOT EXISTS avatar_id TEXT;
