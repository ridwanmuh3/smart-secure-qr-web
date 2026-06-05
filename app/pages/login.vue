<script setup lang="ts">
import { Icon } from '@iconify/vue'

definePageMeta({
  layout: false,
})

const route = useRoute()
const user = useSupabaseUser()
const supabase = useSupabaseClient()
const isLoading = ref(false)
const error = ref('')

/** Normalize redirect target so login cannot redirect to external origins. */
function getSafeRedirectPath(value: unknown, fallback = '/issuer') {
  if (typeof value !== 'string') return fallback
  const candidate = value.trim()
  if (!candidate.startsWith('/')) return fallback
  if (candidate.startsWith('//')) return fallback
  if (candidate.includes('://')) return fallback
  return candidate
}

// Redirect already-authenticated users away from login.
if (user.value) {
  const redirect = getSafeRedirectPath(route.query.redirect, '/issuer')
  await navigateTo(redirect, { replace: true })
}

/** Start Google OAuth login and remember desired in-app redirect. */
async function loginWithGoogle() {
  isLoading.value = true
  error.value = ''
  try {
    const target = getSafeRedirectPath(route.query.redirect, '/issuer')
    sessionStorage.setItem('post_login_redirect', target)
    // Always redirect back to the origin the user is currently on.
    // This means dev (localhost), preview deploys, and prod all "just work",
    // as long as each origin is in the Supabase Redirect URLs allowlist.
    const redirectTo = `${window.location.origin}/oauth/google`
    const { error: signInError } = await supabase.auth.signInWithOAuth({
      provider: 'google',
      options: { redirectTo },
    })
    if (signInError) throw signInError
  }
  catch (e: any) {
    error.value = e?.message || 'Failed to start Google login'
    isLoading.value = false
  }
}
</script>

<template>
  <div
    class="min-h-screen bg-linear-to-br from-emerald-100/70 via-white to-emerald-200/40 flex items-center justify-center p-4">
    <div class="w-full max-w-sm bg-white border border-emerald-100 rounded-2xl shadow-lg p-6">
      <div class="text-start mb-5">
        <div class="inline-flex items-center gap-2 mb-3">
          <div class="w-7 h-7 bg-emerald-600 rounded-lg flex items-center justify-center">
            <Icon icon="lucide:qr-code" class="w-4 h-4 text-white" />
          </div>
          <span class="font-bold text-sm text-emerald-700 tracking-tight">Smart Secure QR</span>
        </div>
        <h1 class="text-2xl font-bold text-gray-900 tracking-tight">Sign In</h1>
        <p class="text-xs text-gray-500 mt-1">
          Continue securely with your Google account
        </p>
      </div>
      <button
        class="w-full py-2.5 px-4 rounded-xl bg-emerald-600 text-white font-semibold hover:bg-emerald-700 transition-all disabled:opacity-60 disabled:cursor-not-allowed flex items-center justify-center gap-2 shadow-sm shadow-emerald-200 cursor-pointer"
        :disabled="isLoading" @click="loginWithGoogle">
        <Icon v-if="isLoading" icon="lucide:loader-2" class="w-4 h-4 animate-spin" />
        <Icon v-else icon="mdi:google" class="w-4 h-4" />
        {{ isLoading ? 'Redirecting...' : 'Sign in with Google' }}
      </button>
      <p v-if="error" class="mt-3 text-sm text-red-600 text-center">{{ error }}</p>
    </div>
  </div>
</template>
