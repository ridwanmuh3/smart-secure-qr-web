import { serverSupabaseClient, serverSupabaseUser } from '#supabase/server'

const clientCache = new WeakMap<any, Promise<any>>()
const userCache = new WeakMap<any, Promise<any>>()

/** Return per-request Supabase client and cache it on the H3 event. */
export function getSupabaseClient(event: any) {
  const existing = clientCache.get(event)
  if (existing) return existing

  const created = serverSupabaseClient(event)
  clientCache.set(event, created)
  return created
}

/** Return per-request Supabase user and cache it on the H3 event. */
export function getSupabaseUser(event: any) {
  const existing = userCache.get(event)
  if (existing) return existing

  const created = serverSupabaseUser(event)
  userCache.set(event, created)
  return created
}
