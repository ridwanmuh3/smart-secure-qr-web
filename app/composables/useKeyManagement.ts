import type { KeyPairInfo } from '#shared/types'

/** Share key management state and API actions across key-related views. */
export function useKeyManagement() {
  const keys = ref<KeyPairInfo[]>([])
  const isLoading = ref(false)
  const error = ref('')

  /** Load shared workspace key list from the server. */
  async function loadKeys() {
    isLoading.value = true
    try {
      const res = await $fetch<{ success: boolean; data: KeyPairInfo[] }>('/api/keys')
      keys.value = res.data
    }
    catch (e: any) {
      error.value = e.message || 'Failed to load keys'
    }
    finally {
      isLoading.value = false
    }
  }

  /** Create a new signing key and refresh key list. */
  async function generateKey(name: string) {
    try {
      await $fetch('/api/keys', { method: 'POST', body: { name } })
      await loadKeys()
    }
    catch (e: any) {
      error.value = e.data?.message || 'Failed to create key'
    }
  }

  /** Revoke an active key and refresh key list. */
  async function revokeKey(id: string) {
    try {
      await $fetch(`/api/keys/${id}`, { method: 'DELETE' })
      await loadKeys()
    }
    catch (e: any) {
      error.value = e.data?.message || 'Failed to revoke key'
    }
  }

  /** Permanently remove a revoked key and refresh key list. */
  async function removeKey(id: string) {
    try {
      await $fetch(`/api/keys/${id}`, {
        method: 'DELETE',
        query: { permanent: true },
      })
      await loadKeys()
    }
    catch (e: any) {
      error.value = e.data?.message || 'Failed to remove key'
    }
  }

  /** Mark a key as default for issuer signing. */
  async function setDefault(id: string) {
    try {
      await $fetch(`/api/keys/${id}/default`, { method: 'PUT' })
      await loadKeys()
    }
    catch (e: any) {
      error.value = e.data?.message || 'Failed to set default key'
    }
  }

  /** Download public key PEM for a shared workspace key. */
  async function exportKey(id: string) {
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
      error.value = e.data?.message || 'Failed to export key'
    }
  }

  /** Download private key PEM for a shared workspace key when available. */
  async function exportPrivate(id: string) {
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
      error.value = e.data?.message || 'Failed to export private key'
    }
  }

  /** Import public or private PEM key and refresh key list. */
  async function importKey(name: string, file: File, keyType: string = 'public') {
    try {
      const formData = new FormData()
      formData.append('name', name)
      formData.append('type', keyType)
      formData.append('file', file)
      await $fetch('/api/keys/import', { method: 'POST', body: formData })
      await loadKeys()
    }
    catch (e: any) {
      error.value = e.data?.message || 'Failed to import key'
    }
  }

  return {
    keys, isLoading, error,
    loadKeys, generateKey, revokeKey, removeKey, setDefault,
    exportKey, exportPrivate, importKey,
  }
}
