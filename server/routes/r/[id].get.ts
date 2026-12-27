import { isValidUuid } from '~~/server/utils/security'
import { getDatabase } from '~~/server/utils/db'
import { issueScanToken } from '~~/server/services/scan-token'

/** Handle scanned QR redirect and issue a one-time verification token. */
export default defineEventHandler(async (event) => {
  const id = getRouterParam(event, 'id')
  if (!id || !isValidUuid(id)) {
    throw createError({ statusCode: 400, statusMessage: 'Invalid ID' })
  }

  const sourceIP = getClientIP(event)
  const result = await issueScanToken(getDatabase(), id, sourceIP)

  if (!result.found) {
    return sendRedirect(event, `/verify/${id}?not_found=1`, 302)
  }

  return sendRedirect(event, `/verify/${id}?token=${encodeURIComponent(result.rawToken!)}`, 302)
})
