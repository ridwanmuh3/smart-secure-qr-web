// ─── Database Row Types ───

export interface KeyPairRow {
  id: string
  owner_id?: string
  name: string
  public_key: string      // base64
  private_key: string | null // base64
  fingerprint: string
  is_default: boolean
  revoked_at?: string | null
  created_at: string
}

export interface QRPayloadRow {
  secure_id: string
  document_hash: string
  file_name: string
  file_size: number
  encrypted_payload: string  // base64
  outer_signature: string    // base64
  timestamp: number
  key_pair_id: string
  public_key?: string | null
  public_key_fingerprint?: string | null
  issuer_id: string
  metadata: string
  signer_name: string
  signer_role: string
  organization_name: string
  signer_email: string
  valid_from: string
  valid_until: string
  created_at: string
}

export interface ScanLogRow {
  id: number
  secure_id: string
  scanned_at: string
  source_ip: string
  source_fingerprint?: string
}

export type CloneRiskLevel = 'low' | 'medium' | 'high'

// ─── API Response Types ───

export interface ApiResponse<T = unknown> {
  success: boolean
  data: T
}

export interface KeyPairInfo {
  id: string
  name: string
  fingerprint: string
  is_default: boolean
  has_private_key: boolean
  revoked_at?: string | null
  created_at: string
}

export interface GenerateResult {
  secure_id: string
  qr_code_base64: string
  signed_pdf_base64: string | null
  document_hash: string
  file_name: string
  file_size: number
  is_pdf: boolean
  public_key: string
}

export interface SignerProfile {
  name: string
  role: string
  organization: string
  email: string
}

export interface VerificationResult {
  status: 'authentic' | 'tampered' | 'not_yet_valid' | 'expired' | 'replay_blocked' | 'cloned' | 'error'
  message: string
  document_hash?: string
  file_name?: string
  file_size?: number
  issuer_id?: string
  issued_at?: string
  valid_from?: string
  valid_until?: string
  metadata?: string
  signer_profile?: SignerProfile
  public_key_hex?: string
  scan_count?: number
  unique_ip_count?: number
  unique_source_count?: number
  clone_risk_score?: number
  clone_risk_level?: CloneRiskLevel
  privacy_mode?: 'source_fingerprint'
  cloning_suspected?: boolean
}

export interface ScanLog {
  id: number
  secure_id: string
  scanned_at: string
  source_ip: string
  source_fingerprint?: string
}

// ─── Frontend Types ───

export interface IssuerConfig {
  key_pair_id: string
  valid_from: string
  valid_until: string
  metadata: string
  issuer_id: string
  signer_name: string
  signer_role: string
  organization_name: string
  signer_email: string
  qr_position: string
  qr_page: number
  qr_size: number
}
