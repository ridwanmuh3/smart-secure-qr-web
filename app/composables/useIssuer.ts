import type { ApiResponse, KeyPairInfo, GenerateResult } from "#shared/types";
import {
  MAX_BINARY_UPLOAD_BYTES,
  MAX_BINARY_UPLOAD_LABEL,
} from "#shared/constants/upload";

/** Share issuer form state and actions for QR generation. */
export function useIssuer() {
  const file = ref<File | null>(null);
  const fileName = ref("");
  const fileSize = ref(0);
  const validFrom = ref("");
  const validUntil = ref("");
  const selectedKeyId = ref("");
  const metadata = ref("");
  const signerName = ref("");
  const signerRole = ref("");
  const organizationName = ref("");
  const signerEmail = ref("");
  const qrPosition = ref("bottom-right");
  const qrPage = ref(0);
  const qrSize = ref(30);
  const isGenerating = ref(false);
  const result = ref<GenerateResult | null>(null);
  const error = ref("");
  const keys = ref<KeyPairInfo[]>([]);

  // Detect PDF uploads so issuer can embed QR into document bytes.
  const isPDF = computed(() => fileName.value.toLowerCase().endsWith(".pdf"));

  /** Extract useful API detail from ofetch errors. */
  function getRequestError(error: any, fallback: string): string {
    return (
      error.data?.statusMessage ||
      error.data?.message ||
      error.statusMessage ||
      error.message ||
      fallback
    );
  }

  /** Format Date into datetime-local input value. */
  function formatDatetimeLocal(d: Date): string {
    const pad = (n: number) => n.toString().padStart(2, "0");
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
  }

  /** Apply common validity window presets to issuer form. */
  function setTimePreset(preset: string) {
    const now = new Date();
    validFrom.value = formatDatetimeLocal(now);
    const end = new Date(now);
    switch (preset) {
      case "hour":
        end.setHours(end.getHours() + 1);
        break;
      case "day":
        end.setDate(end.getDate() + 1);
        break;
      case "week":
        end.setDate(end.getDate() + 7);
        break;
      case "month":
        end.setMonth(end.getMonth() + 1);
        break;
    }
    validUntil.value = formatDatetimeLocal(end);
  }

  /** Store selected document metadata in issuer form state. */
  function setFile(f: File) {
    if (f.size > MAX_BINARY_UPLOAD_BYTES) {
      file.value = null;
      fileName.value = "";
      fileSize.value = 0;
      error.value = `File too large. Netlify deployment supports up to ${MAX_BINARY_UPLOAD_LABEL}.`;
      return;
    }

    file.value = f;
    fileName.value = f.name;
    fileSize.value = f.size;
    error.value = "";
  }

  /** Load active keys and select default signing key when available. */
  async function loadKeys() {
    try {
      const res = await $fetch<ApiResponse<KeyPairInfo[]>>("/api/keys");
      const activeKeys = res.data.filter((k) => !k.revoked_at);
      keys.value = activeKeys;
      const defaultKey = activeKeys.find(
        (k) => k.is_default && k.has_private_key,
      );
      if (defaultKey && !selectedKeyId.value) {
        selectedKeyId.value = defaultKey.id;
      }
    } catch (e: any) {
      console.error("Failed to load keys:", e);
      error.value = getRequestError(
        e,
        "Failed to load signing keys. Check deployed API and Neon database environment variables.",
      );
    }
  }

  /** Validate email format (basic check). */
  function isValidEmail(email: string): boolean {
    return !email || /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
  }

  /** Submit issuer form to create signed QR payload and optional signed PDF. */
  async function generateQR() {
    if (!file.value) { error.value = "Please select a document to sign."; return; }
    if (!selectedKeyId.value) { error.value = "Please select a signing key."; return; }
    if (!validFrom.value || !validUntil.value) { error.value = "Please set both validity start and end times."; return; }
    if (signerEmail.value && !isValidEmail(signerEmail.value)) { error.value = "Please enter a valid email address."; return; }

    isGenerating.value = true;
    error.value = "";

    try {
      const formData = new FormData();
      formData.append("file", file.value);
      formData.append("key_pair_id", selectedKeyId.value);
      formData.append("valid_from", new Date(validFrom.value).toISOString());
      formData.append("valid_until", new Date(validUntil.value).toISOString());
      formData.append("metadata", metadata.value);
      formData.append("signer_name", signerName.value);
      formData.append("signer_role", signerRole.value);
      formData.append("organization_name", organizationName.value);
      formData.append("signer_email", signerEmail.value);
      formData.append("qr_position", qrPosition.value);
      formData.append("qr_page", qrPage.value.toString());
      formData.append("qr_size", qrSize.value.toString());

      const res = await $fetch<ApiResponse<GenerateResult>>(
        "/api/issuer/generate",
        {
          method: "POST",
          body: formData,
        },
      );

      result.value = res.data;
    } catch (e: any) {
      error.value = getRequestError(e, "Failed to create QR code");
    } finally {
      isGenerating.value = false;
    }
  }

  /** Download generated QR PNG from current issuer result. */
  function saveQR() {
    if (!result.value?.qr_code_base64) return;
    const link = document.createElement("a");
    link.href = result.value.qr_code_base64;
    link.download = `qr-${result.value.secure_id}.png`;
    link.click();
  }

  /** Download generated PDF containing embedded secure QR. */
  function savePDF() {
    if (!result.value?.signed_pdf_base64) return;
    const bytes = Uint8Array.from(atob(result.value.signed_pdf_base64), (c) =>
      c.charCodeAt(0),
    );
    const blob = new Blob([bytes], { type: "application/pdf" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `signed-${result.value.file_name}`;
    link.click();
    URL.revokeObjectURL(url);
  }

  /** Reset issuer form output while preserving selected key and time window. */
  function reset() {
    file.value = null;
    fileName.value = "";
    fileSize.value = 0;
    result.value = null;
    error.value = "";
  }

  setTimePreset("day");

  return {
    file,
    fileName,
    fileSize,
    validFrom,
    validUntil,
    selectedKeyId,
    metadata,
    signerName,
    signerRole,
    organizationName,
    signerEmail,
    qrPosition,
    qrPage,
    qrSize,
    isGenerating,
    result,
    error,
    keys,
    isPDF,
    setFile,
    setTimePreset,
    loadKeys,
    generateQR,
    saveQR,
    savePDF,
    reset,
  };
}
