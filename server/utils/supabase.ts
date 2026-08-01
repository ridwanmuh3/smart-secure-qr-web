import { createClient, type SupabaseClient } from "@supabase/supabase-js";
import { createError } from "h3";

let serviceClient: SupabaseClient | null = null;

type SupabaseEnvironment = Record<string, string | undefined>;

/** Resolve server credentials across project and standard Supabase env names. */
export function resolveSupabaseConfig(env: SupabaseEnvironment = process.env) {
  const url = (
    env.SUPABASE_URL ||
    env.NUXT_SUPABASE_URL ||
    env.NUXT_PUBLIC_SUPABASE_URL ||
    ""
  ).trim();
  const serviceKey = (
    env.SUPABASE_SECRET_KEY ||
    env.SUPABASE_SERVICE_ROLE_KEY ||
    env.SUPABASE_SERVICE_KEY ||
    env.NUXT_SUPABASE_SECRET_KEY ||
    env.NUXT_SUPABASE_SERVICE_KEY ||
    env.NUXT_SUPABASE_SERVICE_ROLE_KEY ||
    ""
  ).trim();

  return { url, serviceKey };
}

/** Return server-only Supabase client with RLS bypass. */
export function getSupabaseClient() {
  if (serviceClient) return serviceClient;

  const { url, serviceKey } = resolveSupabaseConfig();
  if (!url || !serviceKey) {
    throw createError({
      statusCode: 503,
      statusMessage: "Missing SUPABASE_URL or SUPABASE_SECRET_KEY/SUPABASE_SERVICE_ROLE_KEY",
    });
  }

  serviceClient = createClient(url, serviceKey, {
    auth: {
      detectSessionInUrl: false,
      persistSession: false,
      autoRefreshToken: false,
    },
  });
  return serviceClient;
}

/** Clear the cached client so the next getSupabaseClient() call rebuilds it (tests only). */
export function resetSupabaseClient() {
  serviceClient = null;
}
