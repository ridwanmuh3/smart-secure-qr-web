<script setup lang="ts">
  import { Icon } from '@iconify/vue'

  const emit = defineEmits<{
    decoded: [data: string]
  }>()

  const scannerRef = ref<any>(null)
  const isStarting = ref(true)
  const errorMsg = ref('')

  /** Stop and clear camera scanner once; safe for remount/unmount races. */
  async function stopScanner() {
    const s = scannerRef.value
    if (!s) return
    scannerRef.value = null       // null out first so re-entrant calls are no-ops
    try { await s.stop() } catch { /* already stopped */ }
    try { await s.clear() } catch { /* DOM already gone */ }
  }

  // Start camera scanner after browser DOM is ready.
  onMounted(async () => {
    try {
      // cspell:ignore Html5Qrcode qrbox
      const { Html5Qrcode } = await import('html5-qrcode')
      const scanner = new Html5Qrcode('qr-reader')
      scannerRef.value = scanner

      await scanner.start(
        { facingMode: 'environment' },
        { fps: 10, qrbox: { width: 250, height: 250 } },
        (decoded: string) => {
          stopScanner()             // stop camera immediately on successful scan
          emit('decoded', decoded)
        },
        () => { },
      )
      isStarting.value = false
    } catch (err: any) {
      handleScannerError(err)
    }
  })

  // Guaranteed to fire when the component is removed from the DOM (v-if toggle).
  onUnmounted(stopScanner)

  /** Convert scanner startup errors into user-facing camera messages. */
  function handleScannerError(err: any) {
    isStarting.value = false
    const msg = String(err?.message || err || '').toLowerCase()
    if (msg.includes('permission') || msg.includes('notallowed')) {
      errorMsg.value = 'Camera access denied. Please allow camera access in your browser settings.'
    } else if (msg.includes('notfound') || msg.includes('no camera')) {
      errorMsg.value = 'No camera device was detected on this device.'
    } else {
      errorMsg.value = 'Unable to start camera scanner. Check camera permissions and try again.'
    }
  }
</script>

<template>
  <div>
    <div v-if="errorMsg" role="alert" class="p-4 bg-red-50 text-red-700 rounded-xl text-sm border border-red-200">
      <Icon icon="lucide:alert-circle" class="inline w-4 h-4 mr-1.5" />
      {{ errorMsg }}
    </div>

    <div v-if="isStarting" class="flex flex-col items-center py-12 text-gray-500">
      <div class="w-14 h-14 rounded-full bg-emerald-50 flex items-center justify-center mb-3">
        <Icon icon="lucide:loader-2" class="w-7 h-7 animate-spin text-emerald-600" />
      </div>
      <p class="text-sm font-medium">Starting camera...</p>
    </div>

    <div id="qr-reader" class="rounded-xl overflow-hidden" />
  </div>
</template>
