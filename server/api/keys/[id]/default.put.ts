import { setDefaultKey } from '~~/server/services/keys'
import { requireAuthUser } from '~~/server/services/auth'
import { isValidUuid } from '~~/server/utils/security'
import { getDatabase } from '~~/server/utils/db'

/** Mark one active owned key as default for issuer workflows. */
export default defineEventHandler(async (event) => {
  const user = await requireAuthUser(event)
  const id = getRouterParam(event, 'id')
  if (!id) return fail('Key ID required')
  if (!isValidUuid(id)) return fail('Key ID is invalid', 422)

  return setDefaultKey(getDatabase(), id, user.id)
})
