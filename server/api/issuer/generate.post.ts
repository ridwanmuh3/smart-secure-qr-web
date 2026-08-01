import { getSupabaseClient } from "~~/server/utils/supabase";
import { isValidUuid } from "~~/server/utils/security";
import { validateSignerProfile } from "#shared/utils/signer-profile";
import { generateSignedDocument } from "~~/server/services/issuer";
import {
  MAX_BINARY_UPLOAD_BYTES,
  MAX_BINARY_UPLOAD_LABEL,
} from "#shared/constants/upload";

/** Handle issuer uploads by signing, time-locking, QR-embedding, and storing payloads. */
export default defineEventHandler(async (event) => {
  try {
    return await handleGenerate(event);
  } catch (error: any) {
    if (error?.statusCode) throw error;

    console.error("Unexpected issuer generation error:", error);
    return fail("Unexpected issuer failure. Check server log for exact cause.", 500);
  }
});

/** Parse and validate the multipart issuer request, then delegate to the issuer service. */
async function handleGenerate(event: any) {
  let formData;
  try {
    formData = await readMultipartFormData(event);
  } catch (error) {
    console.error("Multipart parsing failed:", error);
    return fail("Invalid multipart request", 400);
  }
  if (!formData) return fail("Multipart form data required");

  // Parse multipart fields into typed issuer inputs.
  const field = (name: string) => formData.find((f) => f.name === name)?.data?.toString() || "";
  const keyPairId = field("key_pair_id");
  const validFrom = field("valid_from");
  const validUntil = field("valid_until");
  const metadata = field("metadata");
  const signerName = field("signer_name").trim();
  const signerRole = field("signer_role").trim();
  const organizationName = field("organization_name").trim();
  const signerEmail = field("signer_email").trim();
  const qrPosition = field("qr_position") || "bottom-right";
  const qrPage = parseInt(field("qr_page") || "0", 10);
  const qrSize = parseInt(field("qr_size") || "30", 10);
  const fileField = formData.find((f) => f.name === "file");

  if (!keyPairId) return fail("key_pair_id is required");
  if (!isValidUuid(keyPairId)) return fail("key_pair_id is invalid", 422);
  if (!validFrom || !validUntil) return fail("valid_from and valid_until are required");
  if (!fileField?.data) return fail("File is required");
  if (fileField.data.length > MAX_BINARY_UPLOAD_BYTES) {
    return fail(`File too large (max ${MAX_BINARY_UPLOAD_LABEL})`, 413);
  }
  const profileError = validateSignerProfile({
    name: signerName,
    role: signerRole,
    organization: organizationName,
    email: signerEmail,
  });
  if (profileError) return fail(profileError, 422);

  const validFromDate = new Date(validFrom);
  const validUntilDate = new Date(validUntil);
  if (Number.isNaN(validFromDate.getTime()) || Number.isNaN(validUntilDate.getTime())) {
    return fail("Invalid validity date format", 422);
  }
  if (validUntilDate <= validFromDate) return fail("valid_until must be after valid_from", 422);
  const maxWindowMs = 1000 * 60 * 60 * 24 * 365; // 1 year
  if (validUntilDate.getTime() - validFromDate.getTime() > maxWindowMs) {
    return fail("Validity window too long (max 1 year)", 422);
  }

  const baseUrl = process.env.NUXT_PUBLIC_BASE_URL || getRequestURL(event).origin;

  return await generateSignedDocument(getSupabaseClient(), {
    keyPairId,
    validFromDate,
    validUntilDate,
    metadata,
    signerName,
    signerRole,
    organizationName,
    signerEmail,
    qrPosition,
    qrPage,
    qrSize,
    fileData: Buffer.from(fileField.data),
    fileName: fileField.filename || "unknown",
    baseUrl,
  });
}
