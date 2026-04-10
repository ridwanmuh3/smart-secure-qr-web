import type { VerificationResult } from "#shared/types";

export function useVerifier() {
  const isVerifying = ref(false);
  const verificationResult = ref<VerificationResult | null>(null);
  const error = ref("");
  const activeTab = ref<"document" | "image" | "camera">("document");

  async function verifyFromDocument(file: File) {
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

  async function verifyFromImage(file: File) {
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
