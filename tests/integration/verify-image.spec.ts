import { describe, it, expect, vi } from "vitest";
import { randomUUID } from "node:crypto";
import { PDFDocument } from "pdf-lib";
import { FakeSupabaseDB } from "../fakes/supabase";
import { generateKeyPair } from "../../server/utils/crypto.js";
import { generateQRBuffer, readQRFromImage } from "../../server/utils/qr.js";
import { isValidUuid, parseSecureId } from "../../server/utils/security.js";

vi.mock("~~/server/utils/tlock", async () => {
  const fake = await import("../fakes/tlock");
  return {
    tlockEncrypt: fake.fakeTlockEncrypt,
    tlockDecrypt: fake.fakeTlockDecrypt,
  };
});

const { generateSignedDocument } = await import("../../server/services/issuer");
const { verifySecureId } = await import("../../server/services/verification");

// Mirrors server/api/verifier/verify-image.post.ts: decode the QR image,
// parse the secure_id out of its content, then verify.
async function verifyUploadedImage(db: FakeSupabaseDB, imageBuffer: Buffer) {
  const qrData = await readQRFromImage(imageBuffer);
  if (!qrData) return { data: { status: "invalid_qr" } };
  const secureId = parseSecureId(qrData);
  if (!isValidUuid(secureId)) return { data: { status: "invalid_uuid" } };

  return verifySecureId(db.asClient(), secureId, "203.0.113.1", {
    requireToken: false,
    skipScanLog: true,
  });
}

describe("verify-image flow (QR image upload)", () => {
  async function issue() {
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

    const qrPng = await generateQRBuffer(`https://example.test/r/${result.data.secure_id}`);
    return { db, qrPng };
  }

  it("decodes a generated QR PNG and verifies the payload as authentic", async () => {
    const { db, qrPng } = await issue();
    const result = await verifyUploadedImage(db, qrPng);
    expect(result.data.status).toBe("authentic");
  });

  it("reports invalid_qr when the image has no decodable QR code", async () => {
    const sharp = (await import("sharp")).default;
    const blank = await sharp({
      create: { width: 32, height: 32, channels: 3, background: { r: 255, g: 255, b: 255 } },
    })
      .png()
      .toBuffer();

    const result = await verifyUploadedImage(new FakeSupabaseDB(), blank);
    expect(result.data.status).toBe("invalid_qr");
  });

  it("reports invalid_uuid when the QR content has no UUID pattern", async () => {
    const qr = await generateQRBuffer("not-a-uuid-payload");
    const result = await verifyUploadedImage(new FakeSupabaseDB(), qr);
    expect(result.data.status).toBe("invalid_uuid");
  });
});
