import type { VerificationResult } from "#shared/types";
import {
  MAX_BINARY_UPLOAD_BYTES,
  MAX_BINARY_UPLOAD_LABEL,
} from "#shared/constants/upload";

/** Share verifier state and actions for document, image, and camera workflows. */
export function useVerifier() {
  const isVerifying = ref(false);
  const verificationResult = ref<VerificationResult | null>(null);
  const error = ref("");
  const activeTab = ref<"document" | "image" | "camera">("document");

  /** Upload PDF document and verify embedded secure_id plus document hash. */
  async function verifyFromDocument(file: File) {
    if (file.size > MAX_BINARY_UPLOAD_BYTES) {
      error.value = `File too large. Netlify deployment supports up to ${MAX_BINARY_UPLOAD_LABEL}.`;
      return;
    }

    isVerifying.value = true;
    error.value = "";
    try {
      const formData = new FormData();
      formData.append("file", file);
      const res = await $fetch<{ success: boolean; data: VerificationResult }>(
        "/api/verifier/verify-document",
        {
          method: "POST",
          body: formData,
        },
      );
      verificationResult.value = res.data;
    } catch (e: any) {
      error.value =
        e.data?.message || e.statusMessage || "Failed to verify document";
    } finally {
      isVerifying.value = false;
    }
  }

  /** Upload QR image and verify the decoded secure_id. */
  async function verifyFromImage(file: File) {
    if (file.size > MAX_BINARY_UPLOAD_BYTES) {
      error.value = `Image too large. Netlify deployment supports up to ${MAX_BINARY_UPLOAD_LABEL}.`;
      return;
    }

    isVerifying.value = true;
    error.value = "";
    try {
      const formData = new FormData();
      formData.append("file", file);
      const res = await $fetch<{ success: boolean; data: VerificationResult }>(
        "/api/verifier/verify-image",
        {
          method: "POST",
          body: formData,
        },
      );
      verificationResult.value = res.data;
    } catch (e: any) {
      error.value =
        e.data?.message ||
        e.statusMessage ||
        "Failed to read QR code from image";
    } finally {
      isVerifying.value = false;
    }
  }

  /** Route camera scan output through the one-time-token URL verification flow. */
  async function verifyFromData(qrData: string) {
    // Camera mode now follows URL-based token flow:
    // scan -> /r/:id -> /verify/:id?token=... -> one-time token validation.
    if (qrData.startsWith("http://") || qrData.startsWith("https://")) {
      await navigateTo(qrData, { external: true });
      return;
    }

    error.value =
      "Invalid QR payload. Please scan the original document QR URL.";
  }

  /** Clear current verifier result and error state for a fresh attempt. */
  function reset() {
    verificationResult.value = null;
    error.value = "";
  }

  return {
    isVerifying,
    verificationResult,
    error,
    activeTab,
    verifyFromDocument,
    verifyFromImage,
    verifyFromData,
    reset,
  };
}
