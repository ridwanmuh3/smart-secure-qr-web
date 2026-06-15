import { getSupabaseClient } from '~~/server/utils/supabase'
import { SHARED_WORKSPACE_ID } from '~~/server/utils/workspace'

/** Revoke an owned active key without deleting historical verification material. */
export default defineEventHandler(async (event) => {
  const id = getRouterParam(event, 'id')
  if (!id) return fail('Key ID required')
  const client = await getSupabaseClient(event)
  const { error } = await client
    .from('key_pairs')
    .update({ revoked_at: new Date().toISOString(), is_default: false, revoked_reason: 'revoked' })
    .eq('id', id)
    .eq('owner_id', SHARED_WORKSPACE_ID)
    .is('revoked_at', null)
  if (error) return fail(error.message)

  return ok({ revoked: true })
})
