import { listKeys } from '~~/server/services/keys'
import { getSupabaseClient } from '~~/server/utils/supabase'

/** List shared workspace key metadata without exposing private key bytes. */
export default defineEventHandler(async () => {
  return listKeys(getSupabaseClient())
})
