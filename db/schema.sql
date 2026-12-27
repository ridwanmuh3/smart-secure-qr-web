-- ============================================================
-- Smart Secure QR-Code — Neon Postgres Schema
-- ============================================================
-- Applies all tables, indexes, and functions needed by the
-- server-side data layer. The database is only reached from
-- Nuxt server routes via DATABASE_URL; no client-side access
-- or row-level security policies are required.
-- ============================================================

-- ============================================================
-- Tables
-- ============================================================

CREATE TABLE IF NOT EXISTS users (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  email TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL,
  password_hash TEXT NOT NULL,
  is_demo BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS user_sessions (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash TEXT NOT NULL UNIQUE,
  expires_at TIMESTAMPTZ NOT NULL,
  revoked_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS key_pairs (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  name TEXT NOT NULL,
  public_key TEXT NOT NULL,
  private_key TEXT,
  fingerprint TEXT NOT NULL,
  is_default BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  owner_id UUID DEFAULT '00000000-0000-0000-0000-000000000000',
  revoked_at TIMESTAMPTZ,
  revoked_reason TEXT DEFAULT ''
);

CREATE TABLE IF NOT EXISTS qr_payloads (
  secure_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  document_hash TEXT NOT NULL,
  file_name TEXT NOT NULL,
  file_size INTEGER NOT NULL,
  encrypted_payload TEXT NOT NULL,
  outer_signature TEXT NOT NULL,
  timestamp BIGINT NOT NULL,
  key_pair_id UUID REFERENCES key_pairs(id) ON DELETE SET NULL,
  issuer_id TEXT DEFAULT '',
  metadata TEXT DEFAULT '',
  valid_from TIMESTAMPTZ NOT NULL,
  valid_until TIMESTAMPTZ NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  owner_id UUID DEFAULT '00000000-0000-0000-0000-000000000000',
  public_key TEXT NOT NULL,
  public_key_fingerprint TEXT NOT NULL,
  signer_name TEXT NOT NULL DEFAULT '',
  signer_role TEXT NOT NULL DEFAULT '',
  organization_name TEXT NOT NULL DEFAULT '',
  signer_email TEXT NOT NULL DEFAULT ''
);

COMMENT ON COLUMN public.qr_payloads.key_pair_id IS
  'Managed key reference; becomes null when a revoked key is removed.';
COMMENT ON COLUMN public.qr_payloads.public_key IS
  'Public key snapshot retained for document verification after key rotation.';
COMMENT ON COLUMN public.qr_payloads.public_key_fingerprint IS
  'Fingerprint of public key snapshot used to sign document.';
COMMENT ON COLUMN public.qr_payloads.signer_name IS
  'Name of person signing document.';
COMMENT ON COLUMN public.qr_payloads.signer_role IS
  'Signer position or role within institution or company.';
COMMENT ON COLUMN public.qr_payloads.organization_name IS
  'Institution or company represented by signer.';
COMMENT ON COLUMN public.qr_payloads.signer_email IS
  'Public contact email supplied by signer.';

CREATE TABLE IF NOT EXISTS scan_logs (
  id BIGSERIAL PRIMARY KEY,
  secure_id UUID NOT NULL REFERENCES qr_payloads(secure_id) ON DELETE CASCADE,
  scanned_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  source_ip TEXT DEFAULT '',
  source_fingerprint TEXT DEFAULT ''
);

CREATE TABLE IF NOT EXISTS verification_tokens (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  secure_id UUID NOT NULL REFERENCES qr_payloads(secure_id) ON DELETE CASCADE,
  token_hash TEXT NOT NULL UNIQUE,
  expires_at TIMESTAMPTZ NOT NULL,
  consumed_at TIMESTAMPTZ,
  source_ip TEXT DEFAULT '',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  source_fingerprint TEXT DEFAULT ''
);

CREATE TABLE IF NOT EXISTS qr_scan_sources (
  secure_id UUID NOT NULL REFERENCES qr_payloads(secure_id) ON DELETE CASCADE,
  source_fingerprint TEXT NOT NULL,
  first_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  scan_count INTEGER NOT NULL DEFAULT 1,
  PRIMARY KEY (secure_id, source_fingerprint)
);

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

-- ============================================================
-- Defensive column additions
-- ============================================================
-- These handle cases where the tables already exist from an older
-- version of the schema that lacked these columns.
ALTER TABLE scan_logs ADD COLUMN IF NOT EXISTS source_fingerprint TEXT DEFAULT '';
ALTER TABLE verification_tokens ADD COLUMN IF NOT EXISTS source_fingerprint TEXT DEFAULT '';

-- ============================================================
-- Indexes
-- ============================================================

CREATE INDEX IF NOT EXISTS idx_users_email ON users(email);
CREATE INDEX IF NOT EXISTS idx_user_sessions_user_id ON user_sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_user_sessions_expiry ON user_sessions(expires_at);

CREATE INDEX IF NOT EXISTS idx_key_pairs_default ON key_pairs(is_default) WHERE is_default = TRUE;
CREATE INDEX IF NOT EXISTS idx_key_pairs_owner_id ON key_pairs(owner_id);
CREATE UNIQUE INDEX IF NOT EXISTS uq_key_pairs_one_active_per_owner
  ON key_pairs(owner_id) WHERE revoked_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_qr_payloads_key_pair ON qr_payloads(key_pair_id);
CREATE INDEX IF NOT EXISTS idx_qr_payloads_valid ON qr_payloads(valid_from, valid_until);
CREATE INDEX IF NOT EXISTS idx_qr_payloads_owner_id ON qr_payloads(owner_id);

CREATE INDEX IF NOT EXISTS idx_scan_logs_secure_id ON scan_logs(secure_id);
CREATE INDEX IF NOT EXISTS idx_scan_logs_secure_scanned_at ON scan_logs(secure_id, scanned_at DESC);
CREATE INDEX IF NOT EXISTS idx_scan_logs_secure_source_fingerprint
  ON scan_logs(secure_id, source_fingerprint) WHERE source_fingerprint <> '';

CREATE INDEX IF NOT EXISTS idx_verification_tokens_secure_id ON verification_tokens(secure_id);
CREATE INDEX IF NOT EXISTS idx_verification_tokens_expiry ON verification_tokens(expires_at);
CREATE INDEX IF NOT EXISTS idx_verification_tokens_secure_source_fingerprint
  ON verification_tokens(secure_id, source_fingerprint) WHERE source_fingerprint <> '';

CREATE INDEX IF NOT EXISTS idx_qr_scan_stats_risk ON qr_scan_stats(clone_risk_level, clone_risk_score);

-- ============================================================
-- Functions
-- ============================================================

-- Record a scan and update clone-risk aggregates atomically.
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
#variable_conflict use_column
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
  v_next_score := LEAST(100, GREATEST(0, ROUND((v_prev_score * v_decay) + v_event_score)));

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
    v_next_score::INTEGER,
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
    v_next_score::INTEGER,
    v_next_level,
    v_next_level <> 'low';
END;
$$;

-- Cleanup expired verification tokens (run via scheduled jobs).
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

-- Cleanup expired user sessions (run via scheduled jobs).
CREATE OR REPLACE FUNCTION public.cleanup_expired_user_sessions(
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
  DELETE FROM user_sessions
  WHERE expires_at < NOW() - p_grace_interval
     OR (revoked_at IS NOT NULL AND revoked_at < NOW() - p_grace_interval);

  GET DIAGNOSTICS v_deleted = ROW_COUNT;
  RETURN v_deleted;
END;
$$;
