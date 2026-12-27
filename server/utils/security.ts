import crypto from 'node:crypto'
import net from 'node:net'

const UUID_V4_OR_ANY_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
const BASE64URL_TOKEN_REGEX = /^[A-Za-z0-9_-]{16,128}$/
const URL_SECURE_ID_REGEX = /\/(?:verify|r)\/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:[/?#]|$)/i
const BARE_UUID_REGEX = /([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})/i

/** Validate canonical UUID string before database lookup or routing. */
export function isValidUuid(value: string): boolean {
  return UUID_V4_OR_ANY_REGEX.test(value)
}

/**
 * Extract a secure_id UUID from a raw string, a /verify/:id or /r/:id path,
 * or a full URL containing one of those paths. Returns the input unchanged
 * when no UUID pattern is found, callers should validate with isValidUuid.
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

/** Expand a valid IPv6 address (RFC 4291, including :: and embedded IPv4) to 8 canonical lowercase hextets. */
function expandIPv6Groups(address: string): string[] | null {
  const noZone = address.split('%')[0]!.toLowerCase()
  const halves = noZone.split('::')
  if (halves.length > 2) return null

  const parsePart = (part: string): string[] | null => {
    if (!part) return []
    const tokens = part.split(':')
    const out: string[] = []
    for (let i = 0; i < tokens.length; i++) {
      const tok = tokens[i]!
      if (tok.includes('.')) {
        // Embedded IPv4 must be the last token
        if (i !== tokens.length - 1 || net.isIP(tok) !== 4) return null
        const octets = tok.split('.').map(Number)
        out.push(((octets[0]! << 8) | octets[1]!).toString(16))
        out.push(((octets[2]! << 8) | octets[3]!).toString(16))
      } else {
        if (!/^[0-9a-f]{1,4}$/.test(tok)) return null
        out.push(parseInt(tok, 16).toString(16))
      }
    }
    return out
  }

  const left = parsePart(halves[0]!)
  const right = halves.length === 2 ? parsePart(halves[1]!) : []
  if (!left || !right) return null

  if (halves.length === 1) {
    return left.length === 8 ? left : null
  }

  const missing = 8 - (left.length + right.length)
  if (missing < 1) return null
  return [...left, ...Array<string>(missing).fill('0'), ...right]
}

/** Reduce IP precision before fingerprinting to avoid storing raw client IPs. */
export function normalizeScanSource(sourceIP: string): string {
  const trimmed = sourceIP.trim()
  if (!trimmed) return 'unknown'

  const withoutV4Mapped = trimmed.replace(/^::ffff:/i, '')
  if (net.isIP(withoutV4Mapped) === 4) {
    const parts = withoutV4Mapped.split('.').map(Number)
    return `${parts[0]}.${parts[1]}.${parts[2]}.0/24`
  }

  if (net.isIP(trimmed) === 6) {
    const groups = expandIPv6Groups(trimmed)
    if (groups) {
      // Handle full-form IPv4-mapped IPv6 (0:0:0:0:0:ffff:w.x.y.z)
      if (
        groups[0] === '0' && groups[1] === '0' && groups[2] === '0' &&
        groups[3] === '0' && groups[4] === '0' && groups[5] === 'ffff'
      ) {
        const hi = parseInt(groups[6]!, 16)
        const lo = parseInt(groups[7]!, 16)
        return `${hi >> 8}.${hi & 0xff}.${lo >> 8}.0/24`
      }
      // Canonical /48 prefix = first 3 hextets (48 bits)
      return `${groups[0]}:${groups[1]}:${groups[2]}::/48`
    }
  }

  return trimmed.toLowerCase()
}

/** Create stable keyed fingerprint for scan source without persisting plaintext IP. */
export function fingerprintScanSource(secureId: string, sourceIP: string): string {
  const secret =
    process.env.NUXT_SCAN_FINGERPRINT_SECRET ||
    'development-scan-fingerprint-secret'

  const normalized = normalizeScanSource(sourceIP)
  return crypto
    .createHmac('sha256', secret)
    .update(`${secureId}:${normalized}`)
    .digest('hex')
}

/** Sanitize a user-supplied name for safe inclusion in Content-Disposition filenames. */
export function sanitizeFilenameSegment(name: string, fallback = 'key'): string {
  const cleaned = name
    .replace(/[\r\n\0"\\/;]/g, '_')
    .replace(/[^A-Za-z0-9._-]/g, '_')
    .replace(/_+/g, '_')
    .replace(/^[._-]+|[._-]+$/g, '')
    .slice(0, 64)
  return cleaned || fallback
}
