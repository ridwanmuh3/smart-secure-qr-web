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
    const redirectTo = `${window.location.origin}/oauth/google?redirect=${encodeURIComponent(target)}`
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
  <div class="min-h-screen bg-linear-to-br from-emerald-50 via-white to-emerald-100/40 flex items-center justify-center p-4">
    <div class="w-full max-w-md bg-white border border-gray-200/80 rounded-2xl shadow-sm p-7">
      <div class="text-center mb-6">
        <div class="inline-flex items-center gap-2 text-emerald-700 mb-2">
          <div class="w-8 h-8 bg-emerald-100 rounded-lg flex items-center justify-center">
            <Icon icon="lucide:qr-code" class="w-5 h-5" />
          </div>
          <span class="font-bold text-lg tracking-tight">Smart Secure QR</span>
        </div>
        <p class="text-sm text-gray-600">Sign in to continue</p>
      </div>

      <button
        class="w-full py-3 px-4 rounded-xl border border-gray-300 text-gray-700 font-medium hover:bg-gray-50 transition-all disabled:opacity-60 disabled:cursor-not-allowed flex items-center justify-center gap-2"
        :disabled="isLoading"
        @click="loginWithGoogle"
      >
        <Icon v-if="isLoading" icon="lucide:loader-2" class="w-4 h-4 animate-spin" />
        <Icon v-else icon="mdi:google" class="w-4 h-4" />
        {{ isLoading ? 'Redirecting...' : 'Continue with Google' }}
      </button>

      <p v-if="error" class="mt-4 text-sm text-red-600 text-center">{{ error }}</p>
    </div>
  </div>
</template>
