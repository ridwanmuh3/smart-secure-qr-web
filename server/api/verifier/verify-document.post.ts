import { extractSecureIdFromPDF } from "~~/server/utils/pdf";
import { verifySecureId } from "~~/server/services/verification";
import { hashSHA3 } from "~~/server/utils/crypto";
import { isValidUuid } from "~~/server/utils/security";
import { getSupabaseClient } from "~~/server/utils/supabase";
import {
  MAX_BINARY_UPLOAD_BYTES,
  MAX_BINARY_UPLOAD_LABEL,
} from "#shared/constants/upload";

/** Handle uploaded PDFs by extracting secure_id and comparing signed document hash. */
export default defineEventHandler(async (event) => {
  const formData = await readMultipartFormData(event);
  const fileField = formData?.find((f) => f.name === "file");
  if (!fileField?.data) return fail("PDF file is required");
  if (
    (fileField.type && !fileField.type.includes("pdf")) ||
    !String(fileField.filename || "")
      .toLowerCase()
      .endsWith(".pdf")
  ) {
    return fail("Only PDF file is allowed", 422);
  }
  if (fileField.data.length > MAX_BINARY_UPLOAD_BYTES) {
    return fail(`File too large (max ${MAX_BINARY_UPLOAD_LABEL})`, 413);
  }
  const fileBuffer = Buffer.from(fileField.data);

  // Extract secure_id from PDF metadata
  const secureId = await extractSecureIdFromPDF(fileBuffer);
  if (!secureId || !isValidUuid(secureId))
    return fail("Could not find a QR code in the PDF document", 422);

  const uploadedDocumentHash = hashSHA3(fileBuffer);

  const sourceIP = getClientIP(event);
  return await verifySecureId(getSupabaseClient(), secureId, sourceIP, {
    expectedDocumentHash: uploadedDocumentHash,
    requireToken: false,
    skipScanLog: true, // document upload ≠ physical QR scan; do not count
  });
});
