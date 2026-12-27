import type { ScanLog } from '#shared/types'
import { getDatabase } from '~~/server/utils/db'
import { SHARED_WORKSPACE_ID } from '~~/server/utils/workspace'

/** Return scan log rows for a shared workspace document. */
export default defineEventHandler(async (event) => {
  const id = getRouterParam(event, 'id')
  if (!id) return fail('Secure ID required')

  const db = getDatabase()
  const owned = await db.findOwnedQrPayload(id, SHARED_WORKSPACE_ID)
  if (!owned) return fail('Document not found', 404)

  const data = await db.listScanLogs(id)
  return ok(data as ScanLog[])
})
