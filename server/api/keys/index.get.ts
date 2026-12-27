import { listKeys } from '~~/server/services/keys'
import { getDatabase } from '~~/server/utils/db'

/** List shared workspace key metadata without exposing private key bytes. */
export default defineEventHandler(async () => {
  return listKeys(getDatabase())
})
