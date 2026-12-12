-- Module 08 extension: IAP purchaseToken hash indexing for Google Play RTDN & revocation support

ALTER TABLE iap_receipts
    ADD COLUMN IF NOT EXISTS token_hash TEXT;

CREATE UNIQUE INDEX IF NOT EXISTS idx_iap_receipts_iap_token_hash
    ON iap_receipts(provider, token_hash)
    WHERE token_hash IS NOT NULL AND provider IN ('GooglePlay', 'Apple');
