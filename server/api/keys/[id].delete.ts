import { getSupabaseClient } from '~~/server/utils/supabase'
import { failDatabase } from '~~/server/utils/database'
import { isValidUuid } from '~~/server/utils/security'
import { SHARED_WORKSPACE_ID } from '~~/server/utils/workspace'

/** Revoke an active key or permanently remove an already-revoked key. */
export default defineEventHandler(async (event) => {
  const id = getRouterParam(event, 'id')
  if (!id) return fail('Key ID required')
  if (!isValidUuid(id)) return fail('Key ID is invalid', 422)

  const permanent = getQuery(event).permanent === 'true'
  const client = await getSupabaseClient(event)

  const { data: key, error: lookupError } = await client
    .from('key_pairs')
    .select('id, revoked_at')
    .eq('id', id)
    .eq('owner_id', SHARED_WORKSPACE_ID)
    .maybeSingle()

  if (lookupError) return failDatabase(lookupError, 'find managed key')
  if (!key) return fail('Key not found', 404)

  if (permanent) {
    if (!key.revoked_at) {
      return fail('Only revoked keys can be removed permanently', 409)
    }

    const { data: removedKey, error: removeError } = await client
      .from('key_pairs')
      .delete()
      .eq('id', id)
      .eq('owner_id', SHARED_WORKSPACE_ID)
      .not('revoked_at', 'is', null)
      .select('id')
      .maybeSingle()

    if (removeError?.code === '23503') {
      return fail(
        'Database schema is outdated for removing keys. Apply Supabase migration 009.',
        503,
      )
    }
    if (removeError) return failDatabase(removeError, 'remove revoked key')
    if (!removedKey) return fail('Revoked key not found', 404)

    return ok({ removed: true })
  }

  if (key.revoked_at) return fail('Key is already revoked', 409)

  const { data: revokedKey, error: revokeError } = await client
    .from('key_pairs')
    .update({
      revoked_at: new Date().toISOString(),
      is_default: false,
      revoked_reason: 'revoked',
    })
    .eq('id', id)
    .eq('owner_id', SHARED_WORKSPACE_ID)
    .is('revoked_at', null)
    .select('id')
    .maybeSingle()

  if (revokeError) return failDatabase(revokeError, 'revoke key')
  if (!revokedKey) return fail('Active key not found', 404)

  return ok({ revoked: true })
})
