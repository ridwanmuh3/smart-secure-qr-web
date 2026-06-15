import { readQRFromImage } from "~~/server/utils/qr";
import { verifySecureId } from "~~/server/api/verifier/verify.post";
import { isValidUuid } from "~~/server/utils/security";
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
  let secureId = qrData;
  const urlMatch = qrData.match(/\/(?:verify|r)\/([0-9a-f-]{36})/i);
  if (urlMatch) secureId = urlMatch[1]!;
  const uuidMatch = secureId.match(
    /([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})/i,
  );
  if (uuidMatch?.[1]) secureId = uuidMatch[1];
  if (!isValidUuid(secureId)) return fail("QR payload is invalid", 422);

  const sourceIP = getClientIP(event);
  return await verifySecureId(event, secureId, sourceIP, {
    requireToken: false,
    skipScanLog: true,   // QR image upload ≠ physical QR scan; do not count
  });
});
