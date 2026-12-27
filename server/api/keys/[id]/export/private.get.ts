import { exportPrivateKeyPEM } from '~~/server/services/keys'
import { requireAuthUser } from '~~/server/services/auth'
import { isValidUuid, sanitizeFilenameSegment } from '~~/server/utils/security'
import { getDatabase } from '~~/server/utils/db'

/** Export an owned private key when secret material exists. */
export default defineEventHandler(async (event) => {
  const user = await requireAuthUser(event)
  const id = getRouterParam(event, 'id')
  if (!id) return fail('Key ID required')
  if (!isValidUuid(id)) return fail('Key ID is invalid', 422)

  const { pem, name } = await exportPrivateKeyPEM(getDatabase(), id, user.id)
  const safeName = sanitizeFilenameSegment(name)

  setHeader(event, 'Content-Type', 'application/x-pem-file')
  setHeader(event, 'Content-Disposition', `attachment; filename="${safeName}_private.pem"`)
  return pem
})
