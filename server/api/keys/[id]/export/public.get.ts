import { exportPublicKeyPEM } from '~~/server/services/keys'
import { getSupabaseClient } from '~~/server/utils/supabase'

/** Export a shared workspace public key as PEM. */
export default defineEventHandler(async (event) => {
  const id = getRouterParam(event, 'id')
  if (!id) return fail('Key ID required')

  const { pem, name } = await exportPublicKeyPEM(getSupabaseClient(), id)

  setHeader(event, 'Content-Type', 'application/x-pem-file')
  setHeader(event, 'Content-Disposition', `attachment; filename="${name}_public.pem"`)
  return pem
})
