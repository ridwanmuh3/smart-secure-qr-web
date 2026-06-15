-- ============================================================
-- Repair QR payload public-key snapshot schema
-- ============================================================

-- Some deployments skipped the first section of migration 005, leaving
-- PostgREST unable to insert or select public-key snapshots.
ALTER TABLE public.qr_payloads
  ADD COLUMN IF NOT EXISTS public_key TEXT,
  ADD COLUMN IF NOT EXISTS public_key_fingerprint TEXT;

-- Preserve document verification after key rotation by copying key material
-- into existing payload rows where the snapshot is missing.
UPDATE public.qr_payloads AS payload
SET
  public_key = COALESCE(payload.public_key, key_pair.public_key),
  public_key_fingerprint = COALESCE(
    payload.public_key_fingerprint,
    key_pair.fingerprint
  )
FROM public.key_pairs AS key_pair
WHERE payload.key_pair_id = key_pair.id
  AND (
    payload.public_key IS NULL
    OR payload.public_key_fingerprint IS NULL
  );

COMMENT ON COLUMN public.qr_payloads.public_key IS
  'Public key snapshot retained for document verification after key rotation.';

COMMENT ON COLUMN public.qr_payloads.public_key_fingerprint IS
  'Fingerprint of public key snapshot used to sign document.';

-- Ask Supabase PostgREST to refresh cached table columns after migration.
NOTIFY pgrst, 'reload schema';
