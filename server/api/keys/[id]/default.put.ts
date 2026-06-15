import { getSupabaseClient } from '~~/server/utils/supabase'
import { SHARED_WORKSPACE_ID } from '~~/server/utils/workspace'

/** Mark one active owned key as default for issuer workflows. */
export default defineEventHandler(async (event) => {
  const id = getRouterParam(event, 'id')
  if (!id) return fail('Key ID required')
  const client = await getSupabaseClient(event)

  // Clear all defaults
  await client
    .from('key_pairs')
    .update({ is_default: false })
    .eq('owner_id', SHARED_WORKSPACE_ID)
    .is('revoked_at', null)

  // Set the new default
  const { error } = await client
    .from('key_pairs')
    .update({ is_default: true })
    .eq('id', id)
    .eq('owner_id', SHARED_WORKSPACE_ID)
    .is('revoked_at', null)
  if (error) return fail(error.message)

  return ok({ updated: true })
})
