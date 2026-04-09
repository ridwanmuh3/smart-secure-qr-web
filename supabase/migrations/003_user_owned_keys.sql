-- ============================================================
-- User-owned keys and documents
-- ============================================================

ALTER TABLE key_pairs
  ADD COLUMN IF NOT EXISTS owner_id UUID,
  ADD COLUMN IF NOT EXISTS revoked_at TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS revoked_reason TEXT DEFAULT '';

ALTER TABLE qr_payloads
  ADD COLUMN IF NOT EXISTS owner_id UUID;

-- Backfill best-effort for existing records.
UPDATE key_pairs
SET owner_id = COALESCE(owner_id, '00000000-0000-0000-0000-000000000000')
WHERE owner_id IS NULL;

UPDATE qr_payloads q
SET owner_id = COALESCE(q.owner_id, k.owner_id)
FROM key_pairs k
WHERE q.key_pair_id = k.id
  AND q.owner_id IS NULL;

-- Ensure one active (non-revoked) key per user.
CREATE UNIQUE INDEX IF NOT EXISTS uq_key_pairs_one_active_per_owner
  ON key_pairs(owner_id)
  WHERE revoked_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_key_pairs_owner_id ON key_pairs(owner_id);
CREATE INDEX IF NOT EXISTS idx_qr_payloads_owner_id ON qr_payloads(owner_id);

-- Restrictive RLS for authenticated users only.
DROP POLICY IF EXISTS "key_pairs_select" ON key_pairs;
DROP POLICY IF EXISTS "key_pairs_insert" ON key_pairs;
DROP POLICY IF EXISTS "key_pairs_update" ON key_pairs;
DROP POLICY IF EXISTS "key_pairs_delete" ON key_pairs;

CREATE POLICY "key_pairs_select_own"
  ON key_pairs FOR SELECT
  USING (auth.uid()::text = owner_id::text);

CREATE POLICY "key_pairs_insert_own"
  ON key_pairs FOR INSERT
  WITH CHECK (auth.uid()::text = owner_id::text);

CREATE POLICY "key_pairs_update_own"
  ON key_pairs FOR UPDATE
  USING (auth.uid()::text = owner_id::text)
  WITH CHECK (auth.uid()::text = owner_id::text);

CREATE POLICY "key_pairs_delete_own"
  ON key_pairs FOR DELETE
  USING (auth.uid()::text = owner_id::text);

DROP POLICY IF EXISTS "qr_payloads_select" ON qr_payloads;
DROP POLICY IF EXISTS "qr_payloads_insert" ON qr_payloads;
DROP POLICY IF EXISTS "qr_payloads_update" ON qr_payloads;
DROP POLICY IF EXISTS "qr_payloads_delete" ON qr_payloads;

CREATE POLICY "qr_payloads_select_own"
  ON qr_payloads FOR SELECT
  USING (auth.uid()::text = owner_id::text);

CREATE POLICY "qr_payloads_insert_own"
  ON qr_payloads FOR INSERT
  WITH CHECK (auth.uid()::text = owner_id::text);

CREATE POLICY "qr_payloads_update_own"
  ON qr_payloads FOR UPDATE
  USING (auth.uid()::text = owner_id::text)
  WITH CHECK (auth.uid()::text = owner_id::text);

CREATE POLICY "qr_payloads_delete_own"
  ON qr_payloads FOR DELETE
  USING (auth.uid()::text = owner_id::text);
