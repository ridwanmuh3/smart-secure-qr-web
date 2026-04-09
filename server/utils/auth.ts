import { serverSupabaseUser } from '#supabase/server'

export async function requireUserId(event: any): Promise<string> {
  const user = await serverSupabaseUser(event)
  const userId = user?.id
  if (!userId) {
    throw createError({ statusCode: 401, statusMessage: 'Authentication required' })
  }
  return userId
}
