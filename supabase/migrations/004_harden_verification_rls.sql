-- ============================================================
-- Harden verification tables to authenticated owners only
-- ============================================================

DROP POLICY IF EXISTS "scan_logs_select" ON scan_logs;
DROP POLICY IF EXISTS "scan_logs_insert" ON scan_logs;

CREATE POLICY "scan_logs_select_owner"
  ON scan_logs FOR SELECT
  USING (
    EXISTS (
      SELECT 1
      FROM qr_payloads q
      WHERE q.secure_id = scan_logs.secure_id
        AND q.owner_id::text = auth.uid()::text
    )
  );

CREATE POLICY "scan_logs_insert_owner"
  ON scan_logs FOR INSERT
  WITH CHECK (
    EXISTS (
      SELECT 1
      FROM qr_payloads q
      WHERE q.secure_id = scan_logs.secure_id
        AND q.owner_id::text = auth.uid()::text
    )
  );

ALTER TABLE verification_tokens ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS "verification_tokens_select" ON verification_tokens;
DROP POLICY IF EXISTS "verification_tokens_insert" ON verification_tokens;
DROP POLICY IF EXISTS "verification_tokens_update" ON verification_tokens;

CREATE POLICY "verification_tokens_select_owner"
  ON verification_tokens FOR SELECT
  USING (
    EXISTS (
      SELECT 1
      FROM qr_payloads q
      WHERE q.secure_id = verification_tokens.secure_id
        AND q.owner_id::text = auth.uid()::text
    )
  );

CREATE POLICY "verification_tokens_insert_owner"
  ON verification_tokens FOR INSERT
  WITH CHECK (
    EXISTS (
      SELECT 1
      FROM qr_payloads q
      WHERE q.secure_id = verification_tokens.secure_id
        AND q.owner_id::text = auth.uid()::text
    )
  );

CREATE POLICY "verification_tokens_update_owner"
  ON verification_tokens FOR UPDATE
  USING (
    EXISTS (
      SELECT 1
      FROM qr_payloads q
      WHERE q.secure_id = verification_tokens.secure_id
        AND q.owner_id::text = auth.uid()::text
    )
  )
  WITH CHECK (
    EXISTS (
      SELECT 1
      FROM qr_payloads q
      WHERE q.secure_id = verification_tokens.secure_id
        AND q.owner_id::text = auth.uid()::text
    )
  );
