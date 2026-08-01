import crypto from 'node:crypto'
import net from 'node:net'

const UUID_V4_OR_ANY_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
const BASE64URL_TOKEN_REGEX = /^[A-Za-z0-9_-]{16,128}$/
const URL_SECURE_ID_REGEX = /\/(?:verify|r)\/([0-9a-f-]{36})/i
const BARE_UUID_REGEX = /([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})/i

/** Validate canonical UUID string before database lookup or routing. */
export function isValidUuid(value: string): boolean {
  return UUID_V4_OR_ANY_REGEX.test(value)
}

/**
 * Extract a secure_id UUID from a raw string, a /verify/:id or /r/:id path,
 * or a full URL containing one of those paths. Returns the input unchanged
 * when no UUID pattern is found — callers should validate with isValidUuid.
 */
export function parseSecureId(input: string): string {
  const urlMatch = input.match(URL_SECURE_ID_REGEX)
  if (urlMatch) return urlMatch[1]!

  const uuidMatch = input.match(BARE_UUID_REGEX)
  if (uuidMatch) return uuidMatch[1]!

  return input
}

/** Validate short-lived verification token format before hashing. */
export function isValidToken(value: string): boolean {
  return BASE64URL_TOKEN_REGEX.test(value)
}

/** Reduce IP precision before fingerprinting to avoid storing raw client IPs. */
export function normalizeScanSource(sourceIP: string): string {
  const candidate = sourceIP.trim().replace(/^::ffff:/, '')
  if (!candidate) return 'unknown'

  if (net.isIP(candidate) === 4) {
    const parts = candidate.split('.')
    return `${parts[0]}.${parts[1]}.${parts[2]}.0/24`
  }

  if (net.isIP(candidate) === 6) {
    const prefix = candidate.toLowerCase().split(':').filter(Boolean).slice(0, 4)
    return `${prefix.join(':')}::/48`
  }

  return candidate.toLowerCase()
}

/** Create stable keyed fingerprint for scan source without persisting plaintext IP. */
export function fingerprintScanSource(secureId: string, sourceIP: string): string {
  const secret =
    process.env.NUXT_SCAN_FINGERPRINT_SECRET ||
    process.env.SUPABASE_SECRET_KEY ||
    process.env.SUPABASE_SERVICE_KEY ||
    process.env.SUPABASE_SERVICE_ROLE_KEY ||
    'development-scan-fingerprint-secret'

  const normalized = normalizeScanSource(sourceIP)
  return crypto
    .createHmac('sha256', secret)
    .update(`${secureId}:${normalized}`)
    .digest('hex')
}
