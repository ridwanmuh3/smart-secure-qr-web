import type { KeyPairRow } from '#shared/types'
import { getSupabaseClient } from '~~/server/utils/supabase'
import { SHARED_WORKSPACE_ID } from '~~/server/utils/workspace'

/** List shared workspace key metadata without exposing private key bytes. */
export default defineEventHandler(async (event) => {
  const client = await getSupabaseClient(event)
  const { data, error } = await client
    .from('key_pairs')
    .select('id, name, fingerprint, is_default, private_key, created_at, revoked_at')
    .eq('owner_id', SHARED_WORKSPACE_ID)
    .order('created_at', { ascending: false })

  if (error) return fail(error.message)

  return ok(
    (data as KeyPairRow[]).map(k => ({
      id: k.id,
      name: k.name,
      fingerprint: k.fingerprint,
      is_default: k.is_default,
      has_private_key: !!k.private_key,
      created_at: k.created_at,
      revoked_at: k.revoked_at || null,
    })),
  )
})
