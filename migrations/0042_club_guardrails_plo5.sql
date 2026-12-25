-- Idempotent expand-only backfill: enable PLO5 for existing clubs that already allow PLO4
-- (preserving NLH-only clubs and any clubs where PLO5 is already configured).

UPDATE clubs
SET guardrails_json = jsonb_set(
    guardrails_json,
    '{allowed_variants}',
    (guardrails_json->'allowed_variants') || '["Plo5"]'::jsonb,
    false
)
WHERE jsonb_typeof(guardrails_json->'allowed_variants') = 'array'
  AND (guardrails_json->'allowed_variants') @> '["Plo4"]'::jsonb
  AND NOT ((guardrails_json->'allowed_variants') @> '["Plo5"]'::jsonb);
