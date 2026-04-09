import { serverSupabaseClient, serverSupabaseUser } from '#supabase/server'

const clientCache = new WeakMap<any, Promise<any>>()
const userCache = new WeakMap<any, Promise<any>>()

export function getSupabaseClient(event: any) {
  const existing = clientCache.get(event)
  if (existing) return existing

  const created = serverSupabaseClient(event)
  clientCache.set(event, created)
  return created
}

export function getSupabaseUser(event: any) {
  const existing = userCache.get(event)
  if (existing) return existing

  const created = serverSupabaseUser(event)
  userCache.set(event, created)
  return created
}
