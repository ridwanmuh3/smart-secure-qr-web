<script setup lang="ts">
import { Icon } from '@iconify/vue'

definePageMeta({
  layout: false,
})

const route = useRoute()
const supabase = useSupabaseClient()
const error = ref('')

/** Normalize post-login redirect target to an in-app relative path. */
function getSafeRedirectPath(value: unknown, fallback = '/issuer') {
  if (typeof value !== 'string') return fallback
  const candidate = value.trim()
  if (!candidate.startsWith('/')) return fallback
  if (candidate.startsWith('//')) return fallback
  if (candidate.includes('://')) return fallback
  return candidate
}

/** Complete OAuth flow by navigating to stored or query redirect path. */
async function doRedirect() {
  const stored = sessionStorage.getItem('post_login_redirect')
  if (stored) sessionStorage.removeItem('post_login_redirect')
  const redirect = getSafeRedirectPath(stored || route.query.redirect as string, '/issuer')
  await navigateTo(redirect, { replace: true })
}

// Wait for Supabase OAuth session then redirect user into app.
onMounted(async () => {
  try {
    // Register the listener FIRST so we never miss SIGNED_IN if the PKCE
    // auto-exchange completes before getSession() returns below.
    let resolved = false

    const { data: { subscription } } = supabase.auth.onAuthStateChange(async (event, session) => {
      if ((event === 'SIGNED_IN' || event === 'TOKEN_REFRESHED') && session && !resolved) {
        resolved = true
        subscription.unsubscribe()
        clearTimeout(timeoutId)
        await doRedirect()
      }
    })

    // Timeout: if auth never fires after 20 s, surface an error.
    const timeoutId = setTimeout(() => {
      if (!resolved) {
        subscription.unsubscribe()
        error.value = 'Sign-in timed out. Please try again.'
      }
    }, 20_000)

    // Now check whether the session is already established (PKCE may have
    // completed synchronously before our listener was attached).
    const { data: { session } } = await supabase.auth.getSession()
    if (session && !resolved) {
      resolved = true
      subscription.unsubscribe()
      clearTimeout(timeoutId)
      await doRedirect()
    }
  }
  catch (e: any) {
    error.value = e?.message || 'Failed to complete login'
  }
})
</script>

<template>
  <div class="min-h-screen flex items-center justify-center bg-gray-50 p-4">
    <div class="text-center">
      <Icon v-if="!error" icon="lucide:loader-2" class="w-8 h-8 animate-spin mx-auto text-emerald-600" />
      <p class="mt-3 text-sm text-gray-600">{{ error || 'Completing sign in...' }}</p>
      <NuxtLink v-if="error" to="/login" class="mt-3 inline-block text-sm text-emerald-700 hover:underline">
        Back to login
      </NuxtLink>
    </div>
  </div>
</template>
