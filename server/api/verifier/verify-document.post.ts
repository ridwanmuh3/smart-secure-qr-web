import { extractSecureIdFromPDF } from "~~/server/utils/pdf";
import { verifySecureId } from "~~/server/api/verifier/verify.post";
import { hashSHA3 } from "~~/server/utils/crypto";
import { isValidUuid } from "~~/server/utils/security";

/** Handle uploaded PDFs by extracting secure_id and comparing signed document hash. */
export default defineEventHandler(async (event) => {
  const maxUploadBytes = 20 * 1024 * 1024; // 20MB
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
  if (fileField.data.length > maxUploadBytes) {
    return fail("File too large (max 20MB)", 413);
  }
  const fileBuffer = Buffer.from(fileField.data);

  // Extract secure_id from PDF metadata
  const secureId = await extractSecureIdFromPDF(fileBuffer);
  if (!secureId || !isValidUuid(secureId))
    return fail("Could not find a QR code in the PDF document", 422);

  const uploadedDocumentHash = hashSHA3(fileBuffer);

  const sourceIP = getClientIP(event);
  return await verifySecureId(event, secureId, sourceIP, {
    expectedDocumentHash: uploadedDocumentHash,
    requireToken: false,
    skipScanLog: true, // document upload ≠ physical QR scan; do not count
  });
});
