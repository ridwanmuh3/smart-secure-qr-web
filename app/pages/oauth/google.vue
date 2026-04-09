<script setup lang="ts">
import { Icon } from '@iconify/vue'

definePageMeta({
  layout: false,
})

const route = useRoute()
const supabase = useSupabaseClient()
const error = ref('')

onMounted(async () => {
  try {
    const code = route.query.code
    if (typeof code === 'string' && code) {
      const { error: exchangeError } = await supabase.auth.exchangeCodeForSession(code)
      if (exchangeError) throw exchangeError
    }

    const redirect = typeof route.query.redirect === 'string' ? route.query.redirect : '/issuer'
    await navigateTo(redirect, { replace: true })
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
