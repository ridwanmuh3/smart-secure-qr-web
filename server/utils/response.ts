import type { H3Event } from 'h3'

export function ok<T>(data: T) {
  return { success: true as const, data }
}

export function fail(message: string, statusCode = 400): never {
  throw createError({ statusCode, statusMessage: message })
}

const TRUSTED_PROXY = process.env.NUXT_TRUSTED_PROXY === 'true'

export function getClientIP(event: H3Event): string {
  if (TRUSTED_PROXY) {
    const forwarded = getHeader(event, 'x-forwarded-for')
    if (forwarded) return forwarded.split(',')[0]!.trim()
    const realIp = getHeader(event, 'x-real-ip')
    if (realIp) return realIp.trim()
  }
  return event.node.req.socket?.remoteAddress || ''
}
