import { importKey } from '~~/server/services/keys'
import { requireAuthUser } from '~~/server/services/auth'
import { getDatabase } from '~~/server/utils/db'

/** Handle PEM key imports and normalize them into database storage format. */
export default defineEventHandler(async (event) => {
  const user = await requireAuthUser(event)
  const formData = await readMultipartFormData(event)
  if (!formData) return fail('Form data required')

  const nameField = formData.find(f => f.name === 'name')
  const typeField = formData.find(f => f.name === 'type')
  const fileField = formData.find(f => f.name === 'file')

  const name = nameField?.data?.toString().trim()
  const keyType = typeField?.data?.toString() || 'public'
  const pem = fileField?.data?.toString()
  if (!name) return fail('Key name is required')
  if (name.length > 80) return fail('Key name too long (max 80 chars)', 422)
  if (!pem) return fail('PEM file is required')
  if (pem.length > 20000) return fail('PEM payload too large', 413)

  return importKey(getDatabase(), { name, keyType, pem }, user.id)
})
