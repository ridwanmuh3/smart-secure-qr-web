-- ============================================================
-- Login-free shared workspace
-- ============================================================

-- Consolidate existing user-owned data into one application workspace.
-- Keep only newest active key to satisfy single-active-key workflow.
DROP INDEX IF EXISTS uq_key_pairs_one_active_per_owner;

WITH ranked_active_keys AS (
  SELECT
    id,
    ROW_NUMBER() OVER (
      ORDER BY (private_key IS NOT NULL) DESC, created_at DESC, id DESC
    ) AS position
  FROM key_pairs
  WHERE revoked_at IS NULL
)
UPDATE key_pairs
SET
  revoked_at = NOW(),
  revoked_reason = 'shared_workspace_migration',
  is_default = FALSE
WHERE id IN (
  SELECT id
  FROM ranked_active_keys
  WHERE position > 1
);

UPDATE key_pairs
SET is_default = (revoked_at IS NULL);

UPDATE key_pairs
SET owner_id = '00000000-0000-0000-0000-000000000000';

UPDATE qr_payloads
SET owner_id = '00000000-0000-0000-0000-000000000000';

ALTER TABLE key_pairs
  ALTER COLUMN owner_id SET DEFAULT '00000000-0000-0000-0000-000000000000';

ALTER TABLE qr_payloads
  ALTER COLUMN owner_id SET DEFAULT '00000000-0000-0000-0000-000000000000';

CREATE UNIQUE INDEX IF NOT EXISTS uq_key_pairs_one_active_per_owner
  ON key_pairs(owner_id)
  WHERE revoked_at IS NULL;

-- Scan recording is called only through server service-role client. Remove
-- authenticated-user dependency while preserving atomic aggregate updates.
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

  PERFORM 1
  FROM qr_payloads
  WHERE secure_id = p_secure_id;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'Document not found';
  END IF;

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
  FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.record_qr_scan(UUID, TEXT)
  TO service_role;
