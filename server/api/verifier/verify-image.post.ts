import { readQRFromImage } from "~~/server/utils/qr";
import { verifySecureId } from "~~/server/services/verification";
import { isValidUuid, parseSecureId } from "~~/server/utils/security";
import { getSupabaseClient } from "~~/server/utils/supabase";
import {
  MAX_BINARY_UPLOAD_BYTES,
  MAX_BINARY_UPLOAD_LABEL,
} from "#shared/constants/upload";

/** Handle uploaded QR images by decoding secure_id and running server verification. */
export default defineEventHandler(async (event) => {
  const formData = await readMultipartFormData(event);
  const fileField = formData?.find((f) => f.name === "file");
  if (!fileField?.data) return fail("Image file is required");
  if (fileField.data.length > MAX_BINARY_UPLOAD_BYTES) {
    return fail(`Image too large (max ${MAX_BINARY_UPLOAD_LABEL})`, 413);
  }
  const fileBuffer = Buffer.from(fileField.data);

  const qrData = await readQRFromImage(fileBuffer);
  if (!qrData) return fail("Could not read QR code from image", 422);

  // Parse secure_id from QR data
  const secureId = parseSecureId(qrData);
  if (!isValidUuid(secureId)) return fail("QR payload is invalid", 422);

  const sourceIP = getClientIP(event);
  return await verifySecureId(getSupabaseClient(), secureId, sourceIP, {
    requireToken: false,
    skipScanLog: true,   // QR image upload ≠ physical QR scan; do not count
  });
});
