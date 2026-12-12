-- Module 05 extension: verified-email account linking across social providers

ALTER TABLE auth_bindings
    ADD COLUMN IF NOT EXISTS email_verified BOOLEAN NOT NULL DEFAULT FALSE;

UPDATE auth_bindings
SET email_verified = TRUE
WHERE email IS NOT NULL
  AND BTRIM(email) <> ''
  AND is_private_relay = FALSE
  AND provider IN ('google', 'apple', 'facebook');

CREATE INDEX IF NOT EXISTS idx_auth_bindings_verified_email
    ON auth_bindings (LOWER(BTRIM(email)))
    WHERE email IS NOT NULL AND email_verified = TRUE AND is_private_relay = FALSE;
