import { describe, it, expect, vi } from "vitest";
import { randomUUID } from "node:crypto";
import { PDFDocument } from "pdf-lib";
import { FakeSupabaseDB } from "../fakes/supabase";
import { generateKeyPair } from "../../server/utils/crypto.js";
import { embedQRInPDF, extractSecureIdFromPDF } from "../../server/utils/pdf.js";
import { generateQRBuffer } from "../../server/utils/qr.js";

vi.mock("~~/server/utils/tlock", async () => {
  const fake = await import("../fakes/tlock");
  return {
    tlockEncrypt: fake.fakeTlockEncrypt,
    tlockDecrypt: fake.fakeTlockDecrypt,
  };
});

const { generateSignedDocument } = await import("../../server/services/issuer");
const { verifySecureId } = await import("../../server/services/verification");
const { hashSHA3 } = await import("../../server/utils/crypto.js");

// Mirrors what server/api/verifier/verify-document.post.ts does with an
// uploaded PDF: extract secure_id from metadata, hash the uploaded bytes,
// then run verifySecureId with expectedDocumentHash set.
async function verifyUploadedDocument(db: FakeSupabaseDB, fileBuffer: Buffer) {
  const secureId = await extractSecureIdFromPDF(fileBuffer);
  if (!secureId) throw new Error("no secure_id found in test PDF");
  const uploadedDocumentHash = hashSHA3(fileBuffer);
  return verifySecureId(db.asClient(), secureId, "203.0.113.1", {
    expectedDocumentHash: uploadedDocumentHash,
    requireToken: false,
    skipScanLog: true,
  });
}

describe("verify-document flow (PDF upload)", () => {
  async function issue(): Promise<{ db: FakeSupabaseDB; signedPdf: Buffer }> {
    const db = new FakeSupabaseDB();
    const kp = await generateKeyPair();
    const keyPairId = randomUUID();
    db.seed("key_pairs", [
      {
        id: keyPairId,
        name: "test-key",
        public_key: kp.publicKeyB64,
        private_key: kp.privateKeyB64,
        fingerprint: "deadbeef",
        owner_id: "00000000-0000-0000-0000-000000000000",
        is_default: true,
        revoked_at: null,
        created_at: new Date().toISOString(),
      },
    ]);

    const pdf = await PDFDocument.create();
    pdf.addPage([595, 842]);
    const fileData = Buffer.from(await pdf.save());

    const now = new Date();
    const result = await generateSignedDocument(db.asClient(), {
      keyPairId,
      validFromDate: new Date(now.getTime() - 60_000),
      validUntilDate: new Date(now.getTime() + 3_600_000),
      metadata: "",
      signerName: "",
      signerRole: "",
      organizationName: "",
      signerEmail: "",
      qrPosition: "bottom-right",
      qrPage: 0,
      qrSize: 30,
      fileData,
      fileName: "doc.pdf",
      baseUrl: "https://example.test",
    });

    const signedPdf = Buffer.from(result.data.signed_pdf_base64!, "base64");
    return { db, signedPdf };
  }

  it("extracts secure_id from PDF metadata and verifies an untouched upload as authentic", async () => {
    const { db, signedPdf } = await issue();
    const result = await verifyUploadedDocument(db, signedPdf);
    expect(result.data.status).toBe("authentic");
  });

  it("reports tampered when the uploaded bytes don't match the signed hash", async () => {
    const { db, signedPdf } = await issue();
    const mutated = Buffer.from(signedPdf);
    // Flip a byte in the middle of the file (well past the PDF header).
    const idx = Math.floor(mutated.length / 2);
    mutated[idx] = mutated[idx]! ^ 0xff;

    const result = await verifyUploadedDocument(db, mutated);
    expect(result.data.status).toBe("tampered");
  });

  it("extractSecureIdFromPDF returns null for a PDF with no embedded QR", async () => {
    const pdf = await PDFDocument.create();
    pdf.addPage([595, 842]);
    const plain = Buffer.from(await pdf.save());
    expect(await extractSecureIdFromPDF(plain)).toBe(null);
  });

  it("embedded QR content still decodes to the /r/:id verify URL", async () => {
    const secureId = randomUUID();
    const qr = await generateQRBuffer(`https://example.test/r/${secureId}`);
    const pdf = await PDFDocument.create();
    pdf.addPage([595, 842]);
    const withQr = await embedQRInPDF(Buffer.from(await pdf.save()), qr, {
      position: "bottom-right",
      page: 0,
      sizeMM: 30,
      secureId,
    });
    expect(await extractSecureIdFromPDF(withQr)).toBe(secureId);
  });
});
