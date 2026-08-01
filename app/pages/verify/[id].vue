<script setup lang="ts">
  import { Icon } from '@iconify/vue'
  import type { ApiResponse, VerificationResult } from '#shared/types'

  definePageMeta({
    layout: false,
  })

  const route = useRoute()
  const secureId = route.params.id as string
  // Read one-time verification token from redirected QR URL.
  const routeToken = computed(() => String(route.query.token || ''))

  const isLoading = ref(true)
  const result = ref<VerificationResult | null>(null)
  const error = ref('')

  // Verify scanned QR after route token is available.
  onMounted(async () => {
    // No token → the URL was accessed directly or the token was stripped.
    // Redirect through /r/:id to get a fresh one-time token.
    if (!routeToken.value) {
      await navigateTo(`/r/${secureId}`, { replace: true })
      return
    }
    try {
      const res = await $fetch<ApiResponse<VerificationResult>>('/api/verifier/verify', {
        method: 'POST',
        body: {
          secure_id: secureId,
          token: routeToken.value,
        },
      })
      result.value = res.data
    }
    catch (e: any) {
      error.value = e.data?.message || e.statusMessage || 'Verification failed'
    }
    finally {
      isLoading.value = false
    }
  })
</script>

<template>
  <div
    class="min-h-screen bg-linear-to-br from-emerald-50 via-white to-emerald-50/30 flex items-center justify-center p-4">
    <div class="w-full max-w-md">
      <!-- Header -->
      <div class="text-center mb-6">
        <div class="inline-flex items-center gap-2 text-emerald-700 mb-2">
          <div class="w-8 h-8 bg-emerald-100 rounded-lg flex items-center justify-center">
            <Icon icon="lucide:qr-code" class="w-5 h-5" />
          </div>
          <span class="font-bold text-lg tracking-tight">Smart Secure QR</span>
        </div>
        <p class="text-xs text-gray-500">Document Authenticity Verification</p>
      </div>

      <!-- Loading -->
      <div v-if="isLoading" class="bg-white rounded-2xl border border-gray-200/80 shadow-sm p-10 text-center">
        <div class="w-16 h-16 rounded-full bg-emerald-50 flex items-center justify-center mx-auto mb-4">
          <Icon icon="lucide:loader-2" class="w-8 h-8 animate-spin text-emerald-500" />
        </div>
        <p class="text-sm text-gray-500 font-medium">Verifying document...</p>
      </div>

      <!-- Error -->
      <div v-else-if="error" class="bg-white rounded-2xl border border-gray-200/80 shadow-sm p-10 text-center">
        <div class="w-16 h-16 rounded-full bg-red-50 flex items-center justify-center mx-auto mb-4">
          <Icon icon="lucide:alert-circle" class="w-8 h-8 text-red-400" />
        </div>
        <p class="text-sm text-red-600 font-medium">{{ error }}</p>
      </div>

      <!-- Result -->
      <VerifierVerificationResult v-else-if="result" :result="result" :show-actions="false" />

      <!-- Footer -->
      <p class="text-center text-xs text-gray-400 mt-8">&copy; 2026 Smart Secure QR-Code</p>
    </div>
  </div>
</template>
