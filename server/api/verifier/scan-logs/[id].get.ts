import type { ScanLog } from '#shared/types'
import { getDatabase } from '~~/server/utils/db'
import { failDatabase } from '~~/server/utils/database'
import { requireAuthUser } from '~~/server/services/auth'
import { isValidUuid } from '~~/server/utils/security'

/** Return scan log rows for a document owned by the authenticated user. */
export default defineEventHandler(async (event) => {
  const user = await requireAuthUser(event)
  const id = getRouterParam(event, 'id')
  if (!id) return fail('Secure ID required')
  if (!isValidUuid(id)) return fail('Secure ID is invalid', 422)

  const db = getDatabase()
  let owned = false
  try {
    owned = await db.findOwnedQrPayload(id, user.id)
  } catch (error: any) {
    return failDatabase(error, 'load document')
  }
  if (!owned) return fail('Document not found', 404)

  try {
    const data = await db.listScanLogs(id)
    return ok(data as ScanLog[])
  } catch (error: any) {
    return failDatabase(error, 'load scan logs')
  }
})
