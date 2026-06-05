import { getSupabaseUser } from '~~/server/utils/supabase'

/** Require authenticated Supabase user and return its user id. */
export async function requireUserId(event: any): Promise<string> {
  const user = await getSupabaseUser(event)
  const userId = user?.id
  if (!userId) {
    throw createError({ statusCode: 401, statusMessage: 'Authentication required' })
  }
  return userId
}
