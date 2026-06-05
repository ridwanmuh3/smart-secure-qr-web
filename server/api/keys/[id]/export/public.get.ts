import { publicKeyToPEM } from '~~/server/utils/crypto'
import { requireUserId } from '~~/server/utils/auth'
import { getSupabaseClient } from '~~/server/utils/supabase'

/** Export an owned public key as PEM for external verification or backup. */
export default defineEventHandler(async (event) => {
  const id = getRouterParam(event, 'id')
  if (!id) return fail('Key ID required')
  const userId = await requireUserId(event)

  const client = await getSupabaseClient(event)
  const { data, error } = await client
    .from('key_pairs')
    .select('public_key, name')
    .eq('id', id)
    .eq('owner_id', userId)
    .single()

  if (error || !data) return fail('Key not found', 404)

  const pem = publicKeyToPEM(data.public_key)

  setHeader(event, 'Content-Type', 'application/x-pem-file')
  setHeader(event, 'Content-Disposition', `attachment; filename="${data.name}_public.pem"`)
  return pem
})
