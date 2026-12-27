import type { ApiResponse, VerificationResult } from "#shared/types"
import { getSafeClientError } from "#shared/utils/error-message"
import { MAX_BINARY_UPLOAD_BYTES, MAX_BINARY_UPLOAD_LABEL } from "#shared/constants/upload"

/** Share verifier state and actions for document upload and camera workflows. */
export function useVerifier() {
  const isVerifying = ref(false)
  const verificationResult = ref<VerificationResult | null>(null)
  const error = ref("")
  const activeTab = ref<"document" | "camera">("document")

  /** Upload PDF document and verify embedded secure_id plus document hash. */
  async function verifyFromDocument(file: File) {
    if (file.size > MAX_BINARY_UPLOAD_BYTES) {
      error.value = `File too large. Maximum upload size is ${MAX_BINARY_UPLOAD_LABEL}.`
      return
    }
    if (!file.name.toLowerCase().endsWith(".pdf")) {
      error.value = "Only PDF files are supported for document verification."
      return
    }

    isVerifying.value = true
    error.value = ""
    try {
      const formData = new FormData()
      formData.append("file", file)
      const res = await $fetch<ApiResponse<VerificationResult>>(
        "/api/verifier/verify-document",
        { method: "POST", body: formData },
      )
      verificationResult.value = res.data
    } catch (e: any) {
      error.value = getSafeClientError(
        e,
        "Failed to verify document. The file may not contain a valid QR code.",
      )
    } finally {
      isVerifying.value = false
    }
  }

  /** Route camera scan output through the one-time-token URL verification flow. */
  async function verifyFromData(qrData: string) {
    const trimmed = qrData.trim()
    const uuidPattern = /^\/(?:r|verify)\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i

    try {
      const parsed = new URL(trimmed)
      const isHttp = parsed.protocol === "http:" || parsed.protocol === "https:"
      const sameOrigin = import.meta.client ? parsed.origin === window.location.origin : false
      if (isHttp && sameOrigin && uuidPattern.test(parsed.pathname)) {
        await navigateTo(`${parsed.pathname}${parsed.search}`, { external: true })
        return
      }
    } catch {
      // Not a valid URL — fall through to validation error below.
    }

    error.value = "Invalid QR payload. Please scan the original document QR code URL from this system."
  }

  /** Clear current verifier result and error state for a fresh attempt. */
  function reset() {
    verificationResult.value = null
    error.value = ""
  }

  return {
    isVerifying,
    verificationResult,
    error,
    activeTab,
    verifyFromDocument,
    verifyFromData,
    reset,
  }
}
