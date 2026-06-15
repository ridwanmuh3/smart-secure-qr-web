import { createClient, type SupabaseClient } from '@supabase/supabase-js'

let serviceClient: SupabaseClient | null = null

/** Return server-only Supabase client with RLS bypass. */
export function getSupabaseClient(event: any) {
  if (serviceClient) return serviceClient

  const url = process.env.SUPABASE_URL
  const serviceKey = process.env.SUPABASE_SERVICE_KEY
  if (!url || !serviceKey) {
    throw createError({
      statusCode: 500,
      statusMessage: 'Supabase server configuration is missing',
    })
  }

  serviceClient = createClient(url, serviceKey, {
    auth: {
      detectSessionInUrl: false,
      persistSession: false,
      autoRefreshToken: false,
    },
  })
  return serviceClient
}
