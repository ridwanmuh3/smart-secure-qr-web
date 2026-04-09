import crypto from 'node:crypto'
import { serverSupabaseClient, serverSupabaseUser } from '#supabase/server'
import { isValidUuid } from '~~/server/utils/security'

export default defineEventHandler(async (event) => {
  const id = getRouterParam(event, 'id')
  if (!id || !isValidUuid(id)) {
    throw createError({ statusCode: 400, statusMessage: 'Invalid ID' })
  }

  const user = await serverSupabaseUser(event)
  if (!user?.id) {
    const redirect = encodeURIComponent(`/r/${id}`)
    return sendRedirect(event, `/login?redirect=${redirect}`, 302)
  }

  const client = await serverSupabaseClient(event)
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

  await client.from('verification_tokens').insert({
    secure_id: id,
    token_hash: tokenHash,
    expires_at: expiresAt,
    source_ip: sourceIP,
  })

  // Keep token table compact and reduce stale-token replay window.
  await client
    .from('verification_tokens')
    .delete()
    .lt('expires_at', new Date(Date.now() - 60_000).toISOString())

  return sendRedirect(event, `/verify/${id}?token=${encodeURIComponent(rawToken)}`, 302)
})
