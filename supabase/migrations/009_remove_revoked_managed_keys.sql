  -- ============================================================
  -- Remove revoked managed keys without breaking verification
  -- ============================================================

  -- Complete key snapshots before allowing referenced key rows to be removed.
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

  -- Snapshot columns become verification source after key removal.
  ALTER TABLE public.qr_payloads
    ALTER COLUMN public_key SET NOT NULL,
    ALTER COLUMN public_key_fingerprint SET NOT NULL,
    ALTER COLUMN key_pair_id DROP NOT NULL;

  ALTER TABLE public.qr_payloads
    DROP CONSTRAINT IF EXISTS qr_payloads_key_pair_id_fkey;

  ALTER TABLE public.qr_payloads
    ADD CONSTRAINT qr_payloads_key_pair_id_fkey
    FOREIGN KEY (key_pair_id)
    REFERENCES public.key_pairs(id)
    ON DELETE SET NULL;

  COMMENT ON COLUMN public.qr_payloads.key_pair_id IS
    'Managed key reference; becomes null when a revoked key is removed.';

  NOTIFY pgrst, 'reload schema';
