import crypto from "node:crypto";
import { hashSHA3, sign } from "~~/server/utils/crypto";
import { tlockEncrypt } from "~~/server/utils/tlock";
import { generateQRBase64, generateQRBuffer } from "~~/server/utils/qr";
import { embedQRInPDF } from "~~/server/utils/pdf";
import { getSupabaseClient } from "~~/server/utils/supabase";
import { SHARED_WORKSPACE_ID } from "~~/server/utils/workspace";
import { failDatabase } from "~~/server/utils/database";
import { isValidUuid } from "~~/server/utils/security";
import { validateSignerProfile } from "#shared/utils/signer-profile";

/** Handle issuer uploads by signing, time-locking, QR-embedding, and storing payloads. */
export default defineEventHandler(async (event) => {
  try {
    return await generateDocument(event);
  } catch (error: any) {
    if (error?.statusCode) throw error;

    console.error("Unexpected issuer generation error:", error);
    return fail(
      "Unexpected issuer failure. Check server log for exact cause.",
      500,
    );
  }
});

/** Execute issuer pipeline while route wrapper handles unexpected exceptions. */
async function generateDocument(event: any) {
  const maxUploadBytes = 20 * 1024 * 1024; // 20MB
  let formData;
  try {
    formData = await readMultipartFormData(event);
  } catch (error) {
    console.error("Multipart parsing failed:", error);
    return fail("Invalid multipart request", 400);
  }
  if (!formData) return fail("Multipart form data required");

  // Parse multipart fields into typed issuer inputs.
  const field = (name: string) =>
    formData.find((f) => f.name === name)?.data?.toString() || "";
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
  if (!validFrom || !validUntil)
    return fail("valid_from and valid_until are required");
  if (!fileField?.data) return fail("File is required");
  if (fileField.data.length > maxUploadBytes)
    return fail("File too large (max 20MB)", 413);
  const profileError = validateSignerProfile({
    name: signerName,
    role: signerRole,
    organization: organizationName,
    email: signerEmail,
  });
  if (profileError) return fail(profileError, 422);

  const fileData = Buffer.from(fileField.data);
  const fileName = fileField.filename || "unknown";
  const isPdf = fileName.toLowerCase().endsWith(".pdf");
  const validFromDate = new Date(validFrom);
  const validUntilDate = new Date(validUntil);
  if (
    Number.isNaN(validFromDate.getTime()) ||
    Number.isNaN(validUntilDate.getTime())
  ) {
    return fail("Invalid validity date format", 422);
  }
  if (validUntilDate <= validFromDate)
    return fail("valid_until must be after valid_from", 422);
  const maxWindowMs = 1000 * 60 * 60 * 24 * 365; // 1 year
  if (validUntilDate.getTime() - validFromDate.getTime() > maxWindowMs) {
    return fail("Validity window too long (max 1 year)", 422);
  }

  // Get key pair from Supabase
  const client = await getSupabaseClient(event);
  let keyResult;
  try {
    keyResult = await client
      .from("key_pairs")
      .select("public_key, private_key, fingerprint")
      .eq("id", keyPairId)
      .eq("owner_id", SHARED_WORKSPACE_ID)
      .is("revoked_at", null)
      .single();
  } catch (error: any) {
    return failDatabase(error, "load signing key");
  }
  const { data: keyRow, error: keyErr } = keyResult;

  if (keyErr) {
    if (keyErr.code === "PGRST116") return fail("Key pair not found", 404);
    return failDatabase(keyErr, "load signing key");
  }
  if (!keyRow) return fail("Key pair not found", 404);
  if (!keyRow.private_key) return fail("Key pair has no private key", 422);

  const secureId = crypto.randomUUID();
  const baseUrl =
    process.env.NUXT_PUBLIC_BASE_URL || getRequestURL(event).origin;
  const qrContent = `${baseUrl}/r/${secureId}`;
  let qrBase64: string;
  try {
    qrBase64 = await generateQRBase64(qrContent);
  } catch (error) {
    console.error("QR generation failed:", error);
    return fail("Failed to generate QR image", 500);
  }

  // Build the final document bytes first (for PDF this includes embedded QR + metadata).
  // The stored/signed hash must match what verifier uploads later.
  let documentBytes: Buffer = Buffer.from(fileData);
  let signedPdfBase64: string | null = null;
  if (isPdf) {
    try {
      const qrPng = await generateQRBuffer(qrContent);
      const embeddedPdf = await embedQRInPDF(fileData, qrPng, {
        position: qrPosition,
        page: qrPage,
        sizeMM: qrSize,
        secureId,
      });
      // Normalize to a plain Buffer type expected by TS in this file.
      documentBytes = Buffer.from(embeddedPdf);
      signedPdfBase64 = documentBytes.toString("base64");
    } catch (e: any) {
      console.error("PDF embed error:", e.message);
    }
  }

  // 1. Hash final document (SHA3-256)
  const documentHash = hashSHA3(documentBytes);

  // 2. Inner signature: sign the hash
  const hashBytes = Buffer.from(documentHash, "hex");
  let innerSig: Buffer;
  try {
    innerSig = await sign(keyRow.private_key, hashBytes);
  } catch (error) {
    console.error("Document signing failed:", error);
    return fail(
      "Signing key is invalid. Create or import a new private key.",
      422,
    );
  }

  // 3. Build inner payload: UUID(16) + Hash(32) + SigLen(2) + InnerSig(variable) + FileName
  const uuidBytes = Buffer.from(secureId.replace(/-/g, ""), "hex");
  const sigLenBuf = Buffer.alloc(2);
  sigLenBuf.writeUInt16BE(innerSig.length);
  const innerPayload = Buffer.concat([
    uuidBytes,
    hashBytes,
    sigLenBuf,
    innerSig,
    Buffer.from(fileName, "utf-8"),
  ]);

  // 4. Time-lock encrypt inner payload (unlocks at valid_from)
  let encryptResult: Awaited<ReturnType<typeof tlockEncrypt>>;
  try {
    encryptResult = await tlockEncrypt(innerPayload, validFromDate);
  } catch (error) {
    console.error("Time-lock encryption failed:", error);
    return fail("Time-lock service is unavailable. Try again shortly.", 503);
  }

  // 5. Outer signature: sign(timestamp + encrypted_payload)
  const timestamp = Math.floor(validFromDate.getTime() / 1000);
  const timestampBuf = Buffer.alloc(8);
  timestampBuf.writeBigInt64LE(BigInt(timestamp));

  const outerData = Buffer.concat([
    timestampBuf,
    Buffer.from(encryptResult.ciphertext, "utf-8"),
  ]);
  let outerSig: Buffer;
  try {
    outerSig = await sign(keyRow.private_key, outerData);
  } catch (error) {
    console.error("Payload signing failed:", error);
    return fail(
      "Signing key is invalid. Create or import a new private key.",
      422,
    );
  }

  // 6. Store in Supabase
  let insertResult;
  try {
    insertResult = await client.from("qr_payloads").insert({
      secure_id: secureId,
      document_hash: documentHash,
      file_name: fileName,
      file_size: documentBytes.length,
      encrypted_payload: encryptResult.ciphertext,
      outer_signature: outerSig.toString("base64"),
      timestamp,
      key_pair_id: keyPairId,
      public_key: keyRow.public_key,
      public_key_fingerprint: keyRow.fingerprint,
      owner_id: SHARED_WORKSPACE_ID,
      metadata,
      signer_name: signerName,
      signer_role: signerRole,
      organization_name: organizationName,
      signer_email: signerEmail,
      valid_from: validFromDate.toISOString(),
      valid_until: validUntilDate.toISOString(),
    });
  } catch (error: any) {
    return failDatabase(error, "create document");
  }
  const { error: insertErr } = insertResult;

  if (insertErr) return failDatabase(insertErr, "create document");

  return ok({
    secure_id: secureId,
    qr_code_base64: qrBase64,
    signed_pdf_base64: signedPdfBase64,
    document_hash: documentHash,
    file_name: fileName,
    file_size: documentBytes.length,
    is_pdf: isPdf,
    public_key: keyRow.public_key,
  });
}
