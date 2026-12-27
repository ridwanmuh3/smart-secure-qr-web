import type { ApiResponse, KeyPairInfo } from '#shared/types'
import { getSafeClientError } from '#shared/utils/error-message'

/** Share key management state and API actions across key-related views. */
export function useKeyManagement() {
  const keys = ref<KeyPairInfo[]>([])
  const isLoading = ref(false)
  const error = ref('')
  const isBusy = ref(false) // prevents double-submission on any mutation

  /** Clear stale errors before a new action. */
  function clearError() { error.value = '' }

  /** Load shared workspace key list from the server. */
  async function loadKeys() {
    isLoading.value = true
    clearError()
    try {
      const res = await $fetch<ApiResponse<KeyPairInfo[]>>('/api/keys')
      keys.value = res.data
    }
    catch (e: any) {
      error.value = getSafeClientError(e, 'Failed to load keys. Check your connection and try again.')
    }
    finally {
      isLoading.value = false
    }
  }

  /** Create a new signing key and refresh key list. */
  async function generateKey(name: string) {
    if (isBusy.value) return
    isBusy.value = true
    clearError()
    try {
      await $fetch('/api/keys', { method: 'POST', body: { name } })
      await loadKeys()
    }
    catch (e: any) {
      error.value = getSafeClientError(e, 'Failed to create key. Please try again.')
    }
    finally {
      isBusy.value = false
    }
  }

  /** Revoke an active key and refresh key list. */
  async function revokeKey(id: string) {
    if (isBusy.value) return
    isBusy.value = true
    clearError()
    try {
      await $fetch(`/api/keys/${id}`, { method: 'DELETE' })
      await loadKeys()
    }
    catch (e: any) {
      error.value = getSafeClientError(e, 'Failed to revoke key. It may already be revoked.')
    }
    finally {
      isBusy.value = false
    }
  }

  /** Permanently remove a revoked key and refresh key list. */
  async function removeKey(id: string) {
    if (isBusy.value) return
    isBusy.value = true
    clearError()
    try {
      await $fetch(`/api/keys/${id}`, {
        method: 'DELETE',
        query: { permanent: true },
      })
      await loadKeys()
    }
    catch (e: any) {
      error.value = getSafeClientError(e, 'Failed to remove key. Only revoked keys can be permanently removed.')
    }
    finally {
      isBusy.value = false
    }
  }

  /** Mark a key as default for issuer signing. */
  async function setDefault(id: string) {
    if (isBusy.value) return
    isBusy.value = true
    clearError()
    try {
      await $fetch(`/api/keys/${id}/default`, { method: 'PUT' })
      await loadKeys()
    }
    catch (e: any) {
      error.value = getSafeClientError(e, 'Failed to set default key.')
    }
    finally {
      isBusy.value = false
    }
  }

  /** Download public key PEM for a shared workspace key. */
  async function exportKey(id: string) {
    clearError()
    try {
      const blob = await $fetch<Blob>(`/api/keys/${id}/export/public`, { responseType: 'blob' })
      const url = URL.createObjectURL(blob)
      const link = document.createElement('a')
      link.href = url
      link.download = 'public_key.pem'
      link.click()
      URL.revokeObjectURL(url)
    }
    catch (e: any) {
      error.value = getSafeClientError(e, 'Failed to export public key.')
    }
  }

  /** Download private key PEM for a shared workspace key when available. */
  async function exportPrivate(id: string) {
    clearError()
    try {
      const blob = await $fetch<Blob>(`/api/keys/${id}/export/private`, { responseType: 'blob' })
      const url = URL.createObjectURL(blob)
      const link = document.createElement('a')
      link.href = url
      link.download = 'private_key.pem'
      link.click()
      URL.revokeObjectURL(url)
    }
    catch (e: any) {
      error.value = getSafeClientError(e, 'Failed to export private key. No private key may be stored for this key.')
    }
  }

  /** Import public or private PEM key and refresh key list. */
  async function importKey(name: string, file: File, keyType: string = 'public') {
    if (isBusy.value) return
    isBusy.value = true
    clearError()
    try {
      const formData = new FormData()
      formData.append('name', name)
      formData.append('type', keyType)
      formData.append('file', file)
      await $fetch('/api/keys/import', { method: 'POST', body: formData })
      await loadKeys()
    }
    catch (e: any) {
      error.value = getSafeClientError(e, 'Failed to import key. The file must be a valid ECDSA P-256 PEM key.')
    }
    finally {
      isBusy.value = false
    }
  }

  return {
    keys, isLoading, error, isBusy,
    loadKeys, generateKey, revokeKey, removeKey, setDefault,
    exportKey, exportPrivate, importKey,
  }
}
