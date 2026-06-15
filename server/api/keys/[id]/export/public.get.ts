import { publicKeyToPEM } from '~~/server/utils/crypto'
import { getSupabaseClient } from '~~/server/utils/supabase'
import { SHARED_WORKSPACE_ID } from '~~/server/utils/workspace'

/** Export a shared workspace public key as PEM. */
export default defineEventHandler(async (event) => {
  const id = getRouterParam(event, 'id')
  if (!id) return fail('Key ID required')

  const client = await getSupabaseClient(event)
  const { data, error } = await client
    .from('key_pairs')
    .select('public_key, name')
    .eq('id', id)
    .eq('owner_id', SHARED_WORKSPACE_ID)
    .single()

  if (error || !data) return fail('Key not found', 404)

  const pem = publicKeyToPEM(data.public_key)

  setHeader(event, 'Content-Type', 'application/x-pem-file')
  setHeader(event, 'Content-Disposition', `attachment; filename="${data.name}_public.pem"`)
  return pem
})
