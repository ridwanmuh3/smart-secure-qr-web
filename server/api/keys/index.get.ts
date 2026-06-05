import type { KeyPairRow } from '#shared/types'
import { requireUserId } from '~~/server/utils/auth'
import { getSupabaseClient } from '~~/server/utils/supabase'

/** List key metadata for the authenticated user without exposing private key bytes. */
export default defineEventHandler(async (event) => {
  const userId = await requireUserId(event)
  const client = await getSupabaseClient(event)
  const { data, error } = await client
    .from('key_pairs')
    .select('id, name, fingerprint, is_default, private_key, created_at, revoked_at')
    .eq('owner_id', userId)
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
