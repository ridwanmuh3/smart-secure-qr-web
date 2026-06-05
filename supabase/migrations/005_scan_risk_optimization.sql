-- ============================================================
-- Scan risk aggregation and scalable clone detection
-- ============================================================

-- Store public key snapshot on issued payloads so verification does not
-- depend on a second key_pairs lookup after key rotation/revocation.
ALTER TABLE qr_payloads
  ADD COLUMN IF NOT EXISTS public_key TEXT,
  ADD COLUMN IF NOT EXISTS public_key_fingerprint TEXT;

UPDATE qr_payloads q
SET
  public_key = COALESCE(q.public_key, k.public_key),
  public_key_fingerprint = COALESCE(q.public_key_fingerprint, k.fingerprint)
FROM key_pairs k
WHERE q.key_pair_id = k.id
  AND (q.public_key IS NULL OR q.public_key_fingerprint IS NULL);

-- Keep raw scan rows for audit/research, but store only a keyed source
-- fingerprint for new scans instead of plaintext IP.
ALTER TABLE scan_logs
  ADD COLUMN IF NOT EXISTS source_fingerprint TEXT DEFAULT '';

ALTER TABLE verification_tokens
  ADD COLUMN IF NOT EXISTS source_fingerprint TEXT DEFAULT '';

CREATE INDEX IF NOT EXISTS idx_scan_logs_secure_scanned_at
  ON scan_logs(secure_id, scanned_at DESC);

CREATE INDEX IF NOT EXISTS idx_scan_logs_secure_source_fingerprint
  ON scan_logs(secure_id, source_fingerprint)
  WHERE source_fingerprint <> '';

CREATE INDEX IF NOT EXISTS idx_verification_tokens_secure_source_fingerprint
  ON verification_tokens(secure_id, source_fingerprint)
  WHERE source_fingerprint <> '';

-- One row per source context for one QR. This avoids SELECTing all scan logs
-- just to count distinct IP/source values.
CREATE TABLE IF NOT EXISTS qr_scan_sources (
  secure_id UUID NOT NULL REFERENCES qr_payloads(secure_id) ON DELETE CASCADE,
  source_fingerprint TEXT NOT NULL,
  first_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  scan_count INTEGER NOT NULL DEFAULT 1,
  PRIMARY KEY (secure_id, source_fingerprint)
);

-- Aggregate risk state per QR. Verification reads one row instead of every
-- historical scan row.
CREATE TABLE IF NOT EXISTS qr_scan_stats (
  secure_id UUID PRIMARY KEY REFERENCES qr_payloads(secure_id) ON DELETE CASCADE,
  scan_count INTEGER NOT NULL DEFAULT 0,
  unique_source_count INTEGER NOT NULL DEFAULT 0,
  clone_risk_score INTEGER NOT NULL DEFAULT 0,
  clone_risk_level TEXT NOT NULL DEFAULT 'low'
    CHECK (clone_risk_level IN ('low', 'medium', 'high')),
  first_scanned_at TIMESTAMPTZ,
  last_scanned_at TIMESTAMPTZ,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_qr_scan_stats_risk
  ON qr_scan_stats(clone_risk_level, clone_risk_score);

-- Refresh existing owner policies with direct UUID comparison. This matters for
-- databases that already ran migrations 003/004 before this migration.
DROP POLICY IF EXISTS "key_pairs_select_own" ON key_pairs;
DROP POLICY IF EXISTS "key_pairs_insert_own" ON key_pairs;
DROP POLICY IF EXISTS "key_pairs_update_own" ON key_pairs;
DROP POLICY IF EXISTS "key_pairs_delete_own" ON key_pairs;

CREATE POLICY "key_pairs_select_own"
  ON key_pairs FOR SELECT
  USING (auth.uid() = owner_id);

CREATE POLICY "key_pairs_insert_own"
  ON key_pairs FOR INSERT
  WITH CHECK (auth.uid() = owner_id);

CREATE POLICY "key_pairs_update_own"
  ON key_pairs FOR UPDATE
  USING (auth.uid() = owner_id)
  WITH CHECK (auth.uid() = owner_id);

CREATE POLICY "key_pairs_delete_own"
  ON key_pairs FOR DELETE
  USING (auth.uid() = owner_id);

DROP POLICY IF EXISTS "qr_payloads_select_own" ON qr_payloads;
DROP POLICY IF EXISTS "qr_payloads_insert_own" ON qr_payloads;
DROP POLICY IF EXISTS "qr_payloads_update_own" ON qr_payloads;
DROP POLICY IF EXISTS "qr_payloads_delete_own" ON qr_payloads;

CREATE POLICY "qr_payloads_select_own"
  ON qr_payloads FOR SELECT
  USING (auth.uid() = owner_id);

CREATE POLICY "qr_payloads_insert_own"
  ON qr_payloads FOR INSERT
  WITH CHECK (auth.uid() = owner_id);

CREATE POLICY "qr_payloads_update_own"
  ON qr_payloads FOR UPDATE
  USING (auth.uid() = owner_id)
  WITH CHECK (auth.uid() = owner_id);

CREATE POLICY "qr_payloads_delete_own"
  ON qr_payloads FOR DELETE
  USING (auth.uid() = owner_id);

DROP POLICY IF EXISTS "scan_logs_select_owner" ON scan_logs;
DROP POLICY IF EXISTS "scan_logs_insert_owner" ON scan_logs;

CREATE POLICY "scan_logs_select_owner"
  ON scan_logs FOR SELECT
  USING (
    EXISTS (
      SELECT 1
      FROM qr_payloads q
      WHERE q.secure_id = scan_logs.secure_id
        AND q.owner_id = auth.uid()
    )
  );

CREATE POLICY "scan_logs_insert_owner"
  ON scan_logs FOR INSERT
  WITH CHECK (
    EXISTS (
      SELECT 1
      FROM qr_payloads q
      WHERE q.secure_id = scan_logs.secure_id
        AND q.owner_id = auth.uid()
    )
  );

DROP POLICY IF EXISTS "verification_tokens_select_owner" ON verification_tokens;
DROP POLICY IF EXISTS "verification_tokens_insert_owner" ON verification_tokens;
DROP POLICY IF EXISTS "verification_tokens_update_owner" ON verification_tokens;

CREATE POLICY "verification_tokens_select_owner"
  ON verification_tokens FOR SELECT
  USING (
    EXISTS (
      SELECT 1
      FROM qr_payloads q
      WHERE q.secure_id = verification_tokens.secure_id
        AND q.owner_id = auth.uid()
    )
  );

CREATE POLICY "verification_tokens_insert_owner"
  ON verification_tokens FOR INSERT
  WITH CHECK (
    EXISTS (
      SELECT 1
      FROM qr_payloads q
      WHERE q.secure_id = verification_tokens.secure_id
        AND q.owner_id = auth.uid()
    )
  );

CREATE POLICY "verification_tokens_update_owner"
  ON verification_tokens FOR UPDATE
  USING (
    EXISTS (
      SELECT 1
      FROM qr_payloads q
      WHERE q.secure_id = verification_tokens.secure_id
        AND q.owner_id = auth.uid()
    )
  )
  WITH CHECK (
    EXISTS (
      SELECT 1
      FROM qr_payloads q
      WHERE q.secure_id = verification_tokens.secure_id
        AND q.owner_id = auth.uid()
    )
  );

ALTER TABLE qr_scan_sources ENABLE ROW LEVEL SECURITY;
ALTER TABLE qr_scan_stats ENABLE ROW LEVEL SECURITY;

CREATE POLICY "qr_scan_sources_select_owner"
  ON qr_scan_sources FOR SELECT
  USING (
    EXISTS (
      SELECT 1
      FROM qr_payloads q
      WHERE q.secure_id = qr_scan_sources.secure_id
        AND q.owner_id = auth.uid()
    )
  );

CREATE POLICY "qr_scan_stats_select_owner"
  ON qr_scan_stats FOR SELECT
  USING (
    EXISTS (
      SELECT 1
      FROM qr_payloads q
      WHERE q.secure_id = qr_scan_stats.secure_id
        AND q.owner_id = auth.uid()
    )
  );

-- Record one scan, update source aggregate, apply time-decay scoring, and
-- return current clone risk state. The function keeps the write path atomic.
CREATE OR REPLACE FUNCTION public.record_qr_scan(
  p_secure_id UUID,
  p_source_fingerprint TEXT
)
RETURNS TABLE (
  scan_count INTEGER,
  unique_source_count INTEGER,
  clone_risk_score INTEGER,
  clone_risk_level TEXT,
  cloning_suspected BOOLEAN
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_now TIMESTAMPTZ := NOW();
  v_owner_id UUID;
  v_is_new_source BOOLEAN := FALSE;
  v_prev_scan_count INTEGER := 0;
  v_prev_unique_count INTEGER := 0;
  v_prev_score NUMERIC := 0;
  v_last_scanned_at TIMESTAMPTZ;
  v_delta_seconds NUMERIC;
  v_decay NUMERIC := 0;
  v_event_score NUMERIC := 0;
  v_next_scan_count INTEGER;
  v_next_unique_count INTEGER;
  v_next_score NUMERIC;
  v_next_level TEXT;
BEGIN
  IF p_source_fingerprint IS NULL OR length(trim(p_source_fingerprint)) < 16 THEN
    RAISE EXCEPTION 'Invalid scan source fingerprint';
  END IF;

  SELECT owner_id
  INTO v_owner_id
  FROM qr_payloads
  WHERE secure_id = p_secure_id;

  IF v_owner_id IS NULL OR v_owner_id <> auth.uid() THEN
    RAISE EXCEPTION 'Document not found';
  END IF;

  -- Serialize updates per QR so concurrent scans cannot overwrite aggregate state.
  PERFORM pg_advisory_xact_lock(hashtext('qr_scan'), hashtext(p_secure_id::TEXT));

  INSERT INTO scan_logs (secure_id, source_fingerprint, source_ip)
  VALUES (p_secure_id, p_source_fingerprint, '');

  SELECT s.scan_count, s.unique_source_count, s.clone_risk_score, s.last_scanned_at
  INTO v_prev_scan_count, v_prev_unique_count, v_prev_score, v_last_scanned_at
  FROM qr_scan_stats s
  WHERE s.secure_id = p_secure_id
  FOR UPDATE;

  v_prev_scan_count := COALESCE(v_prev_scan_count, 0);
  v_prev_unique_count := COALESCE(v_prev_unique_count, 0);
  v_prev_score := COALESCE(v_prev_score, 0);

  WITH updated AS (
    UPDATE qr_scan_sources
    SET
      scan_count = scan_count + 1,
      last_seen_at = v_now
    WHERE secure_id = p_secure_id
      AND source_fingerprint = p_source_fingerprint
    RETURNING FALSE AS is_new
  ),
  inserted AS (
    INSERT INTO qr_scan_sources (
      secure_id,
      source_fingerprint,
      first_seen_at,
      last_seen_at,
      scan_count
    )
    SELECT p_secure_id, p_source_fingerprint, v_now, v_now, 1
    WHERE NOT EXISTS (SELECT 1 FROM updated)
    ON CONFLICT DO NOTHING
    RETURNING TRUE AS is_new
  )
  SELECT COALESCE(
    (SELECT is_new FROM inserted LIMIT 1),
    (SELECT is_new FROM updated LIMIT 1),
    FALSE
  )
  INTO v_is_new_source;

  IF v_last_scanned_at IS NOT NULL THEN
    v_delta_seconds := GREATEST(EXTRACT(EPOCH FROM (v_now - v_last_scanned_at)), 0);
    -- 24-hour half-life. Old suspicious activity fades instead of permanently
    -- marking the QR as cloned.
    v_decay := POWER(0.5, v_delta_seconds / 86400.0);
  ELSE
    v_delta_seconds := NULL;
    v_decay := 0;
  END IF;

  IF v_prev_scan_count > 0 THEN
    IF v_is_new_source THEN
      v_event_score := v_event_score + 45;
    ELSE
      v_event_score := v_event_score + 5;
    END IF;

    IF v_delta_seconds IS NOT NULL THEN
      IF v_delta_seconds < 30 THEN
        v_event_score := v_event_score + 25;
      ELSIF v_delta_seconds < 300 THEN
        v_event_score := v_event_score + 15;
      ELSIF v_delta_seconds < 3600 THEN
        v_event_score := v_event_score + 5;
      END IF;
    END IF;

    IF v_prev_scan_count >= 5 AND v_delta_seconds IS NOT NULL AND v_delta_seconds < 300 THEN
      v_event_score := v_event_score + 10;
    END IF;
  END IF;

  v_next_scan_count := v_prev_scan_count + 1;
  v_next_unique_count := v_prev_unique_count + CASE WHEN v_is_new_source THEN 1 ELSE 0 END;
  v_next_score := LEAST(100, GREATEST(0, (v_prev_score * v_decay) + v_event_score));

  IF v_next_score >= 70 THEN
    v_next_level := 'high';
  ELSIF v_next_score >= 35 THEN
    v_next_level := 'medium';
  ELSE
    v_next_level := 'low';
  END IF;

  INSERT INTO qr_scan_stats (
    secure_id,
    scan_count,
    unique_source_count,
    clone_risk_score,
    clone_risk_level,
    first_scanned_at,
    last_scanned_at,
    updated_at
  )
  VALUES (
    p_secure_id,
    v_next_scan_count,
    v_next_unique_count,
    ROUND(v_next_score)::INTEGER,
    v_next_level,
    v_now,
    v_now,
    v_now
  )
  ON CONFLICT (secure_id) DO UPDATE
  SET
    scan_count = EXCLUDED.scan_count,
    unique_source_count = EXCLUDED.unique_source_count,
    clone_risk_score = EXCLUDED.clone_risk_score,
    clone_risk_level = EXCLUDED.clone_risk_level,
    last_scanned_at = EXCLUDED.last_scanned_at,
    updated_at = EXCLUDED.updated_at;

  RETURN QUERY SELECT
    v_next_scan_count,
    v_next_unique_count,
    ROUND(v_next_score)::INTEGER,
    v_next_level,
    v_next_level <> 'low';
END;
$$;

REVOKE ALL ON FUNCTION public.record_qr_scan(UUID, TEXT)
  FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.record_qr_scan(UUID, TEXT)
  TO authenticated;

-- Use from Supabase scheduled jobs or maintenance scripts. Keeping cleanup out
-- of /r/:id avoids a DELETE query on every scan request.
CREATE OR REPLACE FUNCTION public.cleanup_expired_verification_tokens(
  p_grace_interval INTERVAL DEFAULT INTERVAL '1 day'
)
RETURNS INTEGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_deleted INTEGER;
BEGIN
  DELETE FROM verification_tokens
  WHERE expires_at < NOW() - p_grace_interval;

  GET DIAGNOSTICS v_deleted = ROW_COUNT;
  RETURN v_deleted;
END;
$$;

REVOKE ALL ON FUNCTION public.cleanup_expired_verification_tokens(INTERVAL)
  FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.cleanup_expired_verification_tokens(INTERVAL)
  TO service_role;
