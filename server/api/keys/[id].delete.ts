import { removeKey } from '~~/server/services/keys'
import { isValidUuid } from '~~/server/utils/security'
import { getDatabase } from '~~/server/utils/db'

/** Revoke an active key or permanently remove an already-revoked key. */
export default defineEventHandler(async (event) => {
  const id = getRouterParam(event, 'id')
  if (!id) return fail('Key ID required')
  if (!isValidUuid(id)) return fail('Key ID is invalid', 422)

  const permanent = getQuery(event).permanent === 'true'
  return removeKey(getDatabase(), id, permanent)
})
