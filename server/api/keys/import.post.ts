import { importPublicKeyPEM, importPrivateKeyPEM, computeFingerprint } from '~~/server/utils/crypto'
import { requireUserId } from '~~/server/utils/auth'
import { getSupabaseClient } from '~~/server/utils/supabase'

/** Handle PEM key imports and normalize them into database storage format. */
export default defineEventHandler(async (event) => {
  const formData = await readMultipartFormData(event)
  if (!formData) return fail('Form data required')

  const nameField = formData.find(f => f.name === 'name')
  const typeField = formData.find(f => f.name === 'type')
  const fileField = formData.find(f => f.name === 'file')

  const name = nameField?.data?.toString().trim()
  const keyType = typeField?.data?.toString() || 'public'
  const pem = fileField?.data?.toString()
  const userId = await requireUserId(event)

  if (!name) return fail('Key name is required')
  if (name.length > 80) return fail('Key name too long (max 80 chars)', 422)
  if (!pem) return fail('PEM file is required')
  if (pem.length > 20000) return fail('PEM payload too large', 413)

  let publicKeyB64: string
  let privateKeyB64: string | null = null

  if (keyType === 'private' || keyType === 'secret') {
    const imported = importPrivateKeyPEM(pem)
    publicKeyB64 = imported.publicKeyB64
    privateKeyB64 = imported.privateKeyB64
  }
  else {
    const imported = importPublicKeyPEM(pem)
    publicKeyB64 = imported.publicKeyB64
  }

  const fingerprint = computeFingerprint(publicKeyB64)

  const client = await getSupabaseClient(event)

  // Allow one active key per user by revoking existing active key.
  await client
    .from('key_pairs')
    .update({ revoked_at: new Date().toISOString(), is_default: false, revoked_reason: 'rotated' })
    .eq('owner_id', userId)
    .is('revoked_at', null)

  const { data, error } = await client
    .from('key_pairs')
    .insert({
      name,
      public_key: publicKeyB64,
      private_key: privateKeyB64,
      fingerprint,
      owner_id: userId,
      is_default: true,
    })
    .select('id, name, fingerprint, is_default, created_at')
    .single()

  if (error) return fail(error.message)

  return ok({ ...data, has_private_key: !!privateKeyB64 })
})
