import { createError, getHeader, type H3Event } from 'h3'
import { containsSensitiveErrorDetail } from '../../shared/utils/error-message'

/** Wrap successful API payloads in the common response shape. */
export function ok<T>(data: T) {
  return { success: true as const, data }
}

/** Throw an H3 error with sanitized status message handling. */
export function fail(message: string, statusCode = 400): never {
  const safeMessage = containsSensitiveErrorDetail(message)
    ? statusCode === 503
      ? 'Service temporarily unavailable. Please try again shortly.'
      : statusCode >= 500
        ? 'An unexpected error occurred. Please try again.'
        : 'Invalid request.'
    : message
  throw createError({ statusCode, statusMessage: safeMessage, message: safeMessage })
}

const TRUSTED_PROXY = process.env.NUXT_TRUSTED_PROXY === 'true'

/** Resolve client IP from trusted proxy headers or socket address. */
export function getClientIP(event: H3Event): string {
  if (TRUSTED_PROXY) {
    const forwarded = getHeader(event, 'x-forwarded-for')
    if (forwarded) return forwarded.split(',')[0]!.trim()
    const realIp = getHeader(event, 'x-real-ip')
    if (realIp) return realIp.trim()
  }
  return event.node.req.socket?.remoteAddress || ''
}
