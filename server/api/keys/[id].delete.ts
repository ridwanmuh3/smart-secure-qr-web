import { requireUserId } from '~~/server/utils/auth'
import { getSupabaseClient } from '~~/server/utils/supabase'

/** Revoke an owned active key without deleting historical verification material. */
export default defineEventHandler(async (event) => {
  const id = getRouterParam(event, 'id')
  if (!id) return fail('Key ID required')
  const userId = await requireUserId(event)

  const client = await getSupabaseClient(event)
  const { error } = await client
    .from('key_pairs')
    .update({ revoked_at: new Date().toISOString(), is_default: false, revoked_reason: 'revoked' })
    .eq('id', id)
    .eq('owner_id', userId)
    .is('revoked_at', null)
  if (error) return fail(error.message)

  return ok({ revoked: true })
})
