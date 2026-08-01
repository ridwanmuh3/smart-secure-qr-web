import { isValidUuid } from '~~/server/utils/security'
import { getSupabaseClient } from '~~/server/utils/supabase'
import { issueScanToken } from '~~/server/services/scan-token'

/** Handle scanned QR redirect and issue a one-time verification token. */
export default defineEventHandler(async (event) => {
  const id = getRouterParam(event, 'id')
  if (!id || !isValidUuid(id)) {
    throw createError({ statusCode: 400, statusMessage: 'Invalid ID' })
  }

  const sourceIP = getClientIP(event)
  const result = await issueScanToken(getSupabaseClient(), id, sourceIP)

  if (!result.found) {
    return sendRedirect(event, `/verify/${id}`, 302)
  }

  return sendRedirect(event, `/verify/${id}?token=${encodeURIComponent(result.rawToken!)}`, 302)
})
