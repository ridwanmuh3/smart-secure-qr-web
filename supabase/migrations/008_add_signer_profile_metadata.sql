-- ============================================================
-- Structured signer profile metadata
-- ============================================================

ALTER TABLE public.qr_payloads
  ADD COLUMN IF NOT EXISTS signer_name TEXT NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS signer_role TEXT NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS organization_name TEXT NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS signer_email TEXT NOT NULL DEFAULT '';

COMMENT ON COLUMN public.qr_payloads.signer_name IS
  'Name of person signing document.';

COMMENT ON COLUMN public.qr_payloads.signer_role IS
  'Signer position or role within institution or company.';

COMMENT ON COLUMN public.qr_payloads.organization_name IS
  'Institution or company represented by signer.';

COMMENT ON COLUMN public.qr_payloads.signer_email IS
  'Public contact email supplied by signer.';

NOTIFY pgrst, 'reload schema';
