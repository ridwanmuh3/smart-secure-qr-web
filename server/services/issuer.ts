import crypto from "node:crypto";
import type { SupabaseClient } from "@supabase/supabase-js";
import { hashSHA3, sign } from "~~/server/utils/crypto";
import { tlockEncrypt } from "~~/server/utils/tlock";
import { generateQRBase64, generateQRBuffer } from "~~/server/utils/qr";
import { embedQRInPDF } from "~~/server/utils/pdf";
import { SHARED_WORKSPACE_ID } from "~~/server/utils/workspace";
import { failDatabase } from "~~/server/utils/database";
import { ok, fail } from "~~/server/utils/response";

export interface GenerateDocumentInput {
  keyPairId: string;
  validFromDate: Date;
  validUntilDate: Date;
  metadata: string;
  signerName: string;
  signerRole: string;
  organizationName: string;
  signerEmail: string;
  qrPosition: string;
  qrPage: number;
  qrSize: number;
  fileData: Buffer;
  fileName: string;
  /** Origin used to build the /r/:id QR content (NUXT_PUBLIC_BASE_URL or request origin). */
  baseUrl: string;
}

/** Sign, time-lock, QR-embed, and store an issuer document. */
export async function generateSignedDocument(
  client: SupabaseClient,
  input: GenerateDocumentInput,
) {
  const {
    keyPairId, validFromDate, validUntilDate, metadata,
    signerName, signerRole, organizationName, signerEmail,
    qrPosition, qrPage, qrSize, fileData, fileName, baseUrl,
  } = input;

  const isPdf = fileName.toLowerCase().endsWith(".pdf");
  const secureId = crypto.randomUUID();
  const qrContent = `${baseUrl}/r/${secureId}`;

  // Key lookup and QR generation are independent — run in parallel.
  const [keyResult, qrBase64] = await Promise.all([
    (async () => {
      try {
        return await client
          .from("key_pairs")
          .select("public_key, private_key, fingerprint")
          .eq("id", keyPairId)
          .eq("owner_id", SHARED_WORKSPACE_ID)
          .is("revoked_at", null)
          .single();
      } catch (error: any) {
        return { data: null, error };
      }
    })(),
    generateQRBase64(qrContent).catch((error) => {
      console.error("QR generation failed:", error);
      return null;
    }),
  ]);

  if (!qrBase64) return fail("Failed to generate QR image", 500);

  const { data: keyRow, error: keyErr } = keyResult;
  if (keyErr) {
    if (keyErr.code === "PGRST116") return fail("Key pair not found", 404);
    return failDatabase(keyErr, "load signing key");
  }
  if (!keyRow) return fail("Key pair not found", 404);
  if (!keyRow.private_key) return fail("Key pair has no private key", 422);

  // Build final document bytes. For PDFs, embed QR + metadata before hashing.
  let documentBytes = Buffer.from(fileData);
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
      documentBytes = Buffer.from(embeddedPdf);
      signedPdfBase64 = documentBytes.toString("base64");
    } catch (e: any) {
      console.error("PDF embed error:", e.message);
      return fail("Failed to embed QR into PDF", 422);
    }
  }

  // 1. Hash final document (SHA3-256)
  const documentHash = hashSHA3(documentBytes);

  // 2. Inner signature: sign the hash
  const hashBytes = Buffer.from(documentHash, "hex");
  let innerSig: Buffer;
  try {
    innerSig = sign(keyRow.private_key, hashBytes);
  } catch {
    return fail("Signing key is invalid. Create or import a new private key.", 422);
  }

  // 3. Build inner payload: UUID(16) + Hash(32) + SigLen(2) + InnerSig(variable) + FileName
  const uuidBytes = Buffer.from(secureId.replace(/-/g, ""), "hex");
  const sigLenBuf = Buffer.alloc(2);
  sigLenBuf.writeUInt16BE(innerSig.length);
  const innerPayload = Buffer.concat([
    uuidBytes, hashBytes, sigLenBuf, innerSig,
    Buffer.from(fileName, "utf-8"),
  ]);

  // 4. Time-lock encrypt inner payload (unlocks at valid_from)
  let encryptResult: Awaited<ReturnType<typeof tlockEncrypt>>;
  try {
    encryptResult = await tlockEncrypt(innerPayload, validFromDate);
  } catch {
    return fail("Time-lock service is unavailable. Try again shortly.", 503);
  }

  // 5. Outer signature: sign(timestamp + encrypted_payload)
  const timestamp = Math.floor(validFromDate.getTime() / 1000);
  const timestampBuf = Buffer.alloc(8);
  timestampBuf.writeBigInt64LE(BigInt(timestamp));
  const outerData = Buffer.concat([timestampBuf, Buffer.from(encryptResult.ciphertext, "utf-8")]);

  let outerSig: Buffer;
  try {
    outerSig = sign(keyRow.private_key, outerData);
  } catch {
    return fail("Signing key is invalid. Create or import a new private key.", 422);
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
