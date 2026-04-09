-- ============================================================
-- One-Time Verification Tokens (Replay/Clone Mitigation)
-- ============================================================

CREATE TABLE IF NOT EXISTS verification_tokens (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  secure_id UUID NOT NULL REFERENCES qr_payloads(secure_id) ON DELETE CASCADE,
  token_hash TEXT NOT NULL UNIQUE,
  expires_at TIMESTAMPTZ NOT NULL,
  consumed_at TIMESTAMPTZ,
  source_ip TEXT DEFAULT '',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_verification_tokens_secure_id
  ON verification_tokens(secure_id);

CREATE INDEX IF NOT EXISTS idx_verification_tokens_expiry
  ON verification_tokens(expires_at);

ALTER TABLE verification_tokens ENABLE ROW LEVEL SECURITY;

CREATE POLICY "verification_tokens_select"
  ON verification_tokens FOR SELECT USING (true);

CREATE POLICY "verification_tokens_insert"
  ON verification_tokens FOR INSERT WITH CHECK (true);

CREATE POLICY "verification_tokens_update"
  ON verification_tokens FOR UPDATE USING (true) WITH CHECK (true);
