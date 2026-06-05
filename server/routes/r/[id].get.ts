import crypto from 'node:crypto'
import { fingerprintScanSource, isValidUuid } from '~~/server/utils/security'
import { getSupabaseClient, getSupabaseUser } from '~~/server/utils/supabase'

/** Handle scanned QR redirect and issue a one-time verification token. */
export default defineEventHandler(async (event) => {
  const id = getRouterParam(event, 'id')
  if (!id || !isValidUuid(id)) {
    throw createError({ statusCode: 400, statusMessage: 'Invalid ID' })
  }

  const user = await getSupabaseUser(event)
  if (!user?.id) {
    const redirect = encodeURIComponent(`/r/${id}`)
    return sendRedirect(event, `/login?redirect=${redirect}`, 302)
  }

  const client = await getSupabaseClient(event)
  const { data: payload } = await client
    .from('qr_payloads')
    .select('secure_id')
    .eq('secure_id', id)
    .maybeSingle()

  if (!payload) {
    return sendRedirect(event, `/verify/${id}`, 302)
  }

  // Generate short-lived one-time token per scan attempt.
  const rawToken = crypto.randomBytes(24).toString('base64url')
  const tokenHash = crypto.createHash('sha256').update(rawToken).digest('hex')
  const ttlSeconds = Number(process.env.NUXT_VERIFY_TOKEN_TTL_SEC || 90)
  const expiresAt = new Date(Date.now() + Math.max(ttlSeconds, 10) * 1000).toISOString()
  const sourceIP = getClientIP(event)
  const sourceFingerprint = fingerprintScanSource(id, sourceIP)

  await client.from('verification_tokens').insert({
    secure_id: id,
    token_hash: tokenHash,
    expires_at: expiresAt,
    source_ip: '',
    source_fingerprint: sourceFingerprint,
  })

  return sendRedirect(event, `/verify/${id}?token=${encodeURIComponent(rawToken)}`, 302)
})
