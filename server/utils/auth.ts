import crypto from 'node:crypto'
import { getCookie, setCookie, deleteCookie, type H3Event } from 'h3'
import { fail } from './response'

export const SESSION_COOKIE_NAME = 'sqrc_session'

const SCRYPT_N = 16384
const SCRYPT_R = 8
const SCRYPT_P = 1
const SCRYPT_KEYLEN = 64
const SCRYPT_MAXMEM = 64 * 1024 * 1024

const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/

// Dedicated isolated UUID for the built-in demo account so legacy/E2E keys
// under SHARED_WORKSPACE_ID never leak into the demo workspace.
export const DEMO_USER_ID = '11111111-1111-4111-8111-111111111111'

export function getDemoCredentials(): { email: string; password: string; name: string } {
  return {
    email: (process.env.NUXT_DEMO_USER_EMAIL || 'demo@smartqr.local').trim().toLowerCase(),
    password: process.env.NUXT_DEMO_USER_PASSWORD || 'DemoUser!2026',
    name: 'Demo Researcher (FAST RG)',
  }
}

export function normalizeEmail(email: string): string {
  return email.trim().toLowerCase()
}

export function validateAuthEmail(email: string): string | null {
  const normalized = normalizeEmail(email)
  if (!normalized) return 'Email is required'
  if (normalized.length > 320 || normalized.includes('\0')) return 'Email is invalid'
  if (!EMAIL_REGEX.test(normalized)) return 'Email format is invalid'
  return null
}

export function validateAuthPassword(password: string): string | null {
  if (!password) return 'Password is required'
  if (password.length < 8) return 'Password must be at least 8 characters'
  if (password.length > 128) return 'Password must be at most 128 characters'
  if (password.includes('\0')) return 'Password contains invalid characters'
  return null
}

export function validateAuthName(name: string): string | null {
  const trimmed = name.trim()
  if (!trimmed) return 'Name is required'
  if (trimmed.length > 120) return 'Name must be at most 120 characters'
  if (trimmed.includes('\0')) return 'Name contains invalid characters'
  return null
}

/** Hash a plaintext password with per-password random salt using scrypt. */
export async function hashPassword(password: string): Promise<string> {
  const salt = crypto.randomBytes(16)
  const derived = await new Promise<Buffer>((resolve, reject) => {
    crypto.scrypt(
      password,
      salt,
      SCRYPT_KEYLEN,
      { N: SCRYPT_N, r: SCRYPT_R, p: SCRYPT_P, maxmem: SCRYPT_MAXMEM },
      (err, dk) => (err ? reject(err) : resolve(dk)),
    )
  })
  return `scrypt$${SCRYPT_N}$${SCRYPT_R}$${SCRYPT_P}$${salt.toString('hex')}$${derived.toString('hex')}`
}

/** Verify a plaintext password against a stored scrypt hash in constant time. */
export async function verifyPassword(password: string, storedHash: string): Promise<boolean> {
  if (!password || !storedHash || password.length > 128) return false
  const parts = storedHash.split('$')
  if (parts.length !== 6 || parts[0] !== 'scrypt') return false

  const n = Number(parts[1])
  const r = Number(parts[2])
  const p = Number(parts[3])
  const saltHex = parts[4]!
  const dkHex = parts[5]!

  if (
    !Number.isInteger(n) || n < 1024 || n > 65536 || (n & (n - 1)) !== 0 ||
    !Number.isInteger(r) || r < 1 || r > 16 ||
    !Number.isInteger(p) || p < 1 || p > 4 ||
    !/^[0-9a-f]{32}$/i.test(saltHex) ||
    !/^[0-9a-f]{128}$/i.test(dkHex)
  ) {
    return false
  }

  try {
    const salt = Buffer.from(saltHex, 'hex')
    const expected = Buffer.from(dkHex, 'hex')
    const derived = await new Promise<Buffer>((resolve, reject) => {
      crypto.scrypt(
        password,
        salt,
        expected.length,
        { N: n, r, p, maxmem: SCRYPT_MAXMEM },
        (err, dk) => (err ? reject(err) : resolve(dk)),
      )
    })
    return derived.length === expected.length && crypto.timingSafeEqual(derived, expected)
  } catch {
    return false
  }
}

/** Generate a 256-bit random session token and its SHA-256 storage digest. */
export function createSessionToken(): { rawToken: string; tokenHash: string } {
  const rawToken = crypto.randomBytes(32).toString('base64url')
  const tokenHash = hashSessionToken(rawToken)
  return { rawToken, tokenHash }
}

export function hashSessionToken(rawToken: string): string {
  return crypto.createHash('sha256').update(rawToken).digest('hex')
}

export function getSessionTtlSeconds(): number {
  const parsed = Number(process.env.NUXT_SESSION_TTL_SEC ?? 60 * 60 * 24 * 7)
  if (!Number.isFinite(parsed)) return 60 * 60 * 24 * 7
  return Math.min(60 * 60 * 24 * 30, Math.max(300, Math.floor(parsed)))
}

export function setSessionCookie(event: H3Event, rawToken: string, ttlSeconds: number): void {
  setCookie(event, SESSION_COOKIE_NAME, rawToken, {
    httpOnly: true,
    sameSite: 'lax',
    secure: process.env.NODE_ENV === 'production',
    path: '/',
    maxAge: ttlSeconds,
  })
}

export function clearSessionCookie(event: H3Event): void {
  deleteCookie(event, SESSION_COOKIE_NAME, {
    httpOnly: true,
    sameSite: 'lax',
    secure: process.env.NODE_ENV === 'production',
    path: '/',
  })
}

export function readSessionCookie(event: H3Event): string | null {
  const raw = getCookie(event, SESSION_COOKIE_NAME)
  if (!raw || !/^[A-Za-z0-9_-]{32,128}$/.test(raw)) return null
  return raw
}

// ─── Sliding-window rate limiter for auth endpoints ───

const AUTH_RATE_WINDOW_MS = 5 * 60 * 1000
const AUTH_RATE_MAX_ATTEMPTS = 20
const authAttempts = new Map<string, number[]>()

export function checkAuthRateLimit(key: string, nowMs = Date.now()): void {
  const cutoff = nowMs - AUTH_RATE_WINDOW_MS
  const recent = (authAttempts.get(key) || []).filter((ts) => ts > cutoff)
  if (recent.length >= AUTH_RATE_MAX_ATTEMPTS) {
    authAttempts.set(key, recent)
    fail('Too many authentication attempts. Try again in a few minutes.', 429)
  }
  recent.push(nowMs)
  if (authAttempts.size > 2048) {
    const oldest = authAttempts.keys().next().value
    if (oldest !== undefined) authAttempts.delete(oldest)
  }
  authAttempts.set(key, recent)
}

export function resetAuthRateLimit(): void {
  authAttempts.clear()
}
