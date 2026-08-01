import { setDefaultKey } from '~~/server/services/keys'
import { getSupabaseClient } from '~~/server/utils/supabase'

/** Mark one active owned key as default for issuer workflows. */
export default defineEventHandler(async (event) => {
  const id = getRouterParam(event, 'id')
  if (!id) return fail('Key ID required')

  return setDefaultKey(getSupabaseClient(), id)
})
