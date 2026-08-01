import { exportPrivateKeyPEM } from '~~/server/services/keys'
import { getSupabaseClient } from '~~/server/utils/supabase'

/** Export a shared workspace private key when secret material exists. */
export default defineEventHandler(async (event) => {
  const id = getRouterParam(event, 'id')
  if (!id) return fail('Key ID required')

  const { pem, name } = await exportPrivateKeyPEM(getSupabaseClient(), id)

  setHeader(event, 'Content-Type', 'application/x-pem-file')
  setHeader(event, 'Content-Disposition', `attachment; filename="${name}_private.pem"`)
  return pem
})
