const UUID_V4_OR_ANY_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
const BASE64URL_TOKEN_REGEX = /^[A-Za-z0-9_-]{16,128}$/

export function isValidUuid(value: string): boolean {
  return UUID_V4_OR_ANY_REGEX.test(value)
}

export function isValidToken(value: string): boolean {
  return BASE64URL_TOKEN_REGEX.test(value)
}

export function getSafeRedirectPath(value: unknown, fallback = '/issuer'): string {
  if (typeof value !== 'string') return fallback
  const candidate = value.trim()
  // Only allow relative in-app paths to prevent open redirect/session phishing.
  if (!candidate.startsWith('/')) return fallback
  if (candidate.startsWith('//')) return fallback
  if (candidate.includes('://')) return fallback
  return candidate
}
