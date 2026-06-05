import { requireUserId } from '~~/server/utils/auth'
import { getSupabaseClient } from '~~/server/utils/supabase'

/** Mark one active owned key as default for issuer workflows. */
export default defineEventHandler(async (event) => {
  const id = getRouterParam(event, 'id')
  if (!id) return fail('Key ID required')
  const userId = await requireUserId(event)

  const client = await getSupabaseClient(event)

  // Clear all defaults
  await client
    .from('key_pairs')
    .update({ is_default: false })
    .eq('owner_id', userId)
    .is('revoked_at', null)

  // Set the new default
  const { error } = await client
    .from('key_pairs')
    .update({ is_default: true })
    .eq('id', id)
    .eq('owner_id', userId)
    .is('revoked_at', null)
  if (error) return fail(error.message)

  return ok({ updated: true })
})
