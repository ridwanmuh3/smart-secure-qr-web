import { requireUserId } from '~~/server/utils/auth'
import { getSupabaseClient } from '~~/server/utils/supabase'

/** Return scan log rows for a document owned by the authenticated user. */
export default defineEventHandler(async (event) => {
  const id = getRouterParam(event, 'id')
  if (!id) return fail('Secure ID required')
  const userId = await requireUserId(event)

  const client = await getSupabaseClient(event)
  const { data: payload } = await client
    .from('qr_payloads')
    .select('secure_id')
    .eq('secure_id', id)
    .eq('owner_id', userId)
    .maybeSingle()

  if (!payload) return fail('Document not found', 404)

  const { data, error } = await client
    .from('scan_logs')
    .select('id, secure_id, scanned_at, source_ip, source_fingerprint')
    .eq('secure_id', id)
    .order('scanned_at', { ascending: false })

  if (error) return fail(error.message)

  return ok(data)
})
