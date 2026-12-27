import { listKeys } from '~~/server/services/keys'
import { requireAuthUser } from '~~/server/services/auth'
import { getDatabase } from '~~/server/utils/db'

/** List authenticated user's key metadata without exposing private key bytes. */
export default defineEventHandler(async (event) => {
  const user = await requireAuthUser(event)
  return listKeys(getDatabase(), user.id)
})
