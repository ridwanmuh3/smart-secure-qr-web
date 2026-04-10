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

function getSafeRedirectPath(value: unknown, fallback = '/issuer') {
  if (typeof value !== 'string') return fallback
  const candidate = value.trim()
  if (!candidate.startsWith('/')) return fallback
  if (candidate.startsWith('//')) return fallback
  if (candidate.includes('://')) return fallback
  return candidate
}

if (user.value) {
  const redirect = getSafeRedirectPath(route.query.redirect, '/issuer')
  await navigateTo(redirect, { replace: true })
}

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
      <div class="text-center mb-5">
        <div class="inline-flex items-center justify-center w-10 h-10 rounded-xl bg-emerald-100 mb-3">
          <Icon icon="lucide:qr-code" class="w-5 h-5 text-emerald-700" />
        </div>
        <h1 class="text-2xl font-bold text-gray-900 tracking-tight">Sign In</h1>
        <p class="text-xs text-gray-500 mt-1">
          Continue securely with your Google account
        </p>
      </div>

      <button
        class="w-full py-2.5 px-4 rounded-xl bg-emerald-600 text-white font-semibold hover:bg-emerald-700 transition-all disabled:opacity-60 disabled:cursor-not-allowed flex items-center justify-center gap-2 shadow-sm shadow-emerald-200"
        :disabled="isLoading"
        @click="loginWithGoogle"
      >
        <Icon v-if="isLoading" icon="lucide:loader-2" class="w-4 h-4 animate-spin" />
        <Icon v-else icon="mdi:google" class="w-4 h-4" />
        {{ isLoading ? 'Redirecting...' : 'Sign in with Google' }}
      </button>

      <p class="mt-3 text-[11px] text-gray-500 text-center">Only Google OAuth is accepted for login.</p>
      <p v-if="error" class="mt-3 text-sm text-red-600 text-center">{{ error }}</p>
    </div>
  </div>
</template>
