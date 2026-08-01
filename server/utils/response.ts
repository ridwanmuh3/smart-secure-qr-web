import { createError, getHeader, type H3Event } from 'h3'

/** Wrap successful API payloads in the common response shape. */
export function ok<T>(data: T) {
  return { success: true as const, data }
}

/** Throw an H3 error with consistent status message handling. */
export function fail(message: string, statusCode = 400): never {
  throw createError({ statusCode, statusMessage: message, message })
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
