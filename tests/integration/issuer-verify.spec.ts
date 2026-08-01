import { describe, it, expect, beforeAll, vi } from "vitest";
import { randomUUID } from "node:crypto";
import { PDFDocument } from "pdf-lib";
import { FakeSupabaseDB } from "../fakes/supabase";
import { generateKeyPair, sign } from "../../server/utils/crypto.js";

// The issuer/verification services import tlockEncrypt/tlockDecrypt from
// server/utils/tlock at module load — mock it before importing the
// services so both pick up the deterministic local fake, not the real
// Drand network client.
vi.mock("~~/server/utils/tlock", async () => {
  const fake = await import("../fakes/tlock");
  return {
    tlockEncrypt: fake.fakeTlockEncrypt,
    tlockDecrypt: fake.fakeTlockDecrypt,
  };
});

const { generateSignedDocument } = await import("../../server/services/issuer");
const { verifySecureId } = await import("../../server/services/verification");

async function dummyPdf(): Promise<Buffer> {
  const pdf = await PDFDocument.create();
  pdf.addPage([595, 842]);
  return Buffer.from(await pdf.save());
}

describe("issuer -> verifier pipeline", () => {
  let db: FakeSupabaseDB;
  let keyPairId: string;
  let privateKeyB64: string;

  beforeAll(async () => {
    const kp = await generateKeyPair();
    privateKeyB64 = kp.privateKeyB64;
    keyPairId = randomUUID();
  });

  function seedActiveKey() {
    db = new FakeSupabaseDB();
    db.seed("key_pairs", [
      {
        id: keyPairId,
        name: "test-key",
        public_key: null as any, // filled below after generateKeyPair in each test via closure
        private_key: privateKeyB64,
        fingerprint: "deadbeef",
        owner_id: "00000000-0000-0000-0000-000000000000",
        is_default: true,
        revoked_at: null,
        created_at: new Date().toISOString(),
      },
    ]);
  }

  async function issueDocument(overrides: Partial<{ validFromDate: Date; validUntilDate: Date }> = {}) {
    seedActiveKey();
    const kp = await generateKeyPair();
    // Overwrite with a fresh matching pair so public/private are consistent per test.
    db.rows("key_pairs")[0]!.public_key = kp.publicKeyB64;
    db.rows("key_pairs")[0]!.private_key = kp.privateKeyB64;

    const fileData = await dummyPdf();
    const now = new Date();
    const result = await generateSignedDocument(db.asClient(), {
      keyPairId,
      validFromDate: overrides.validFromDate ?? new Date(now.getTime() - 60_000),
      validUntilDate: overrides.validUntilDate ?? new Date(now.getTime() + 3_600_000),
      metadata: "",
      signerName: "Jane Doe",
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
    return { result, kp };
  }

  it("authentic roundtrip: issue then verify succeeds", async () => {
    const { result } = await issueDocument();
    expect(result.success).toBe(true);
    const secureId = result.data.secure_id;

    const verified = await verifySecureId(db.asClient(), secureId, "203.0.113.1", {
      requireToken: false,
      skipScanLog: true,
    });
    expect(verified.data.status).toBe("authentic");
  });

  it("tampered: uploaded content hash mismatch is rejected", async () => {
    const { result } = await issueDocument();
    const secureId = result.data.secure_id;

    const verified = await verifySecureId(db.asClient(), secureId, "203.0.113.1", {
      requireToken: false,
      skipScanLog: true,
      expectedDocumentHash: "0".repeat(64),
    });
    expect(verified.data.status).toBe("tampered");
  });

  // Regression test for the async-verify bug (server/utils/crypto.ts): sign/verify
  // were declared async, so `if (!ecdsaVerify(...))` in the route never awaited the
  // Promise. A Promise is always truthy, so every signature — forged or not — passed.
  it("tampered: forged outer signature is rejected", async () => {
    const { result } = await issueDocument();
    const secureId = result.data.secure_id;
    const row = db.rows("qr_payloads").find((r) => r.secure_id === secureId)!;
    row.outer_signature = Buffer.from(row.outer_signature, "base64").fill(0).toString("base64");

    const verified = await verifySecureId(db.asClient(), secureId, "203.0.113.1", {
      requireToken: false,
      skipScanLog: true,
    });
    expect(verified.data.status).toBe("tampered");
  });

  it("tampered: forged inner signature is rejected (outer re-signed to isolate inner check)", async () => {
    const { result, kp } = await issueDocument();
    const secureId = result.data.secure_id;
    const row = db.rows("qr_payloads").find((r) => r.secure_id === secureId)!;

    // Decrypt (fake tlock), corrupt only the inner signature bytes, re-encrypt,
    // then re-sign the outer envelope so only the INNER check can fail.
    const { fakeTlockDecrypt, fakeTlockEncrypt } = await import("../fakes/tlock");
    const decrypted = await fakeTlockDecrypt(row.encrypted_payload);
    const sigLen = decrypted.readUInt16BE(48);
    const corrupted = Buffer.from(decrypted);
    corrupted.fill(0, 50, 50 + sigLen);

    const unlockAt = new Date(row.valid_from);
    const { ciphertext } = await fakeTlockEncrypt(corrupted, unlockAt);
    row.encrypted_payload = ciphertext;

    const timestampBuf = Buffer.alloc(8);
    timestampBuf.writeBigInt64LE(BigInt(row.timestamp));
    const outerData = Buffer.concat([timestampBuf, Buffer.from(ciphertext, "utf-8")]);
    row.outer_signature = sign(kp.privateKeyB64, outerData).toString("base64");

    const verified = await verifySecureId(db.asClient(), secureId, "203.0.113.1", {
      requireToken: false,
      skipScanLog: true,
    });
    expect(verified.data.status).toBe("tampered");
  });

  it("tampered: signature verified against a different key pair's public key", async () => {
    const { result } = await issueDocument();
    const secureId = result.data.secure_id;
    const row = db.rows("qr_payloads").find((r) => r.secure_id === secureId)!;

    const other = await generateKeyPair();
    row.public_key = other.publicKeyB64;

    const verified = await verifySecureId(db.asClient(), secureId, "203.0.113.1", {
      requireToken: false,
      skipScanLog: true,
    });
    expect(verified.data.status).toBe("tampered");
  });

  it("not_yet_valid: valid_from is in the future", async () => {
    const now = new Date();
    const { result } = await issueDocument({
      validFromDate: new Date(now.getTime() + 3_600_000),
      validUntilDate: new Date(now.getTime() + 7_200_000),
    });
    const secureId = result.data.secure_id;

    const verified = await verifySecureId(db.asClient(), secureId, "203.0.113.1", {
      requireToken: false,
      skipScanLog: true,
    });
    expect(verified.data.status).toBe("not_yet_valid");
  });

  it("expired: valid_until is in the past", async () => {
    const now = new Date();
    const { result } = await issueDocument({
      validFromDate: new Date(now.getTime() - 7_200_000),
      validUntilDate: new Date(now.getTime() - 3_600_000),
    });
    const secureId = result.data.secure_id;

    const verified = await verifySecureId(db.asClient(), secureId, "203.0.113.1", {
      requireToken: false,
      skipScanLog: true,
    });
    expect(verified.data.status).toBe("expired");
  });

  it("error: unknown secure_id reports not found", async () => {
    seedActiveKey();
    const verified = await verifySecureId(db.asClient(), randomUUID(), "203.0.113.1", {
      requireToken: false,
      skipScanLog: true,
    });
    expect(verified.data.status).toBe("error");
  });
});
