import { describe, it, expect, vi } from "vitest";
import { randomUUID } from "node:crypto";
import { PDFDocument } from "pdf-lib";
import { FakeSupabaseDB } from "../fakes/supabase";
import { generateKeyPair, sign } from "../../server/utils/crypto.js";

vi.mock("~~/server/utils/tlock", async () => {
  const fake = await import("../fakes/tlock");
  return {
    tlockEncrypt: fake.fakeTlockEncrypt,
    tlockDecrypt: fake.fakeTlockDecrypt,
  };
});

const { generateSignedDocument } = await import("../../server/services/issuer");
const { verifySecureId } = await import("../../server/services/verification");
const { fakeTlockEncrypt } = await import("../fakes/tlock");

async function dummyPdf(): Promise<Buffer> {
  const pdf = await PDFDocument.create();
  pdf.addPage([595, 842]);
  return Buffer.from(await pdf.save());
}

async function issue(db: FakeSupabaseDB, keyPairId: string) {
  const kp = await generateKeyPair();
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
    fileData: await dummyPdf(),
    fileName: "doc.pdf",
    baseUrl: "https://example.test",
  });
  return { secureId: result.data.secure_id as string, kp };
}

describe("verification service: error paths", () => {
  it("reports status error when secure_id has no public_key snapshot and no key_pair_id", async () => {
    const db = new FakeSupabaseDB();
    const secureId = randomUUID();
    db.seed("qr_payloads", [
      {
        secure_id: secureId,
        document_hash: "0".repeat(64),
        file_name: "doc.pdf",
        file_size: 1,
        encrypted_payload: "",
        outer_signature: "",
        timestamp: 0,
        key_pair_id: null,
        public_key: null,
        metadata: "",
        signer_name: "",
        signer_role: "",
        organization_name: "",
        signer_email: "",
        valid_from: new Date(Date.now() - 60_000).toISOString(),
        valid_until: new Date(Date.now() + 60_000).toISOString(),
        created_at: new Date().toISOString(),
      },
    ]);

    const result = await verifySecureId(db.asClient(), secureId, "203.0.113.1", {
      requireToken: false,
      skipScanLog: true,
    });
    expect(result.data.status).toBe("error");
  });

  it("reports status error when the key_pair_id fallback lookup finds no public_key", async () => {
    const db = new FakeSupabaseDB();
    const secureId = randomUUID();
    const keyPairId = randomUUID();
    db.seed("key_pairs", [{ id: keyPairId, public_key: null }]);
    db.seed("qr_payloads", [
      {
        secure_id: secureId,
        document_hash: "0".repeat(64),
        file_name: "doc.pdf",
        file_size: 1,
        encrypted_payload: "",
        outer_signature: "",
        timestamp: 0,
        key_pair_id: keyPairId,
        public_key: null,
        metadata: "",
        signer_name: "",
        signer_role: "",
        organization_name: "",
        signer_email: "",
        valid_from: new Date(Date.now() - 60_000).toISOString(),
        valid_until: new Date(Date.now() + 60_000).toISOString(),
        created_at: new Date().toISOString(),
      },
    ]);

    const result = await verifySecureId(db.asClient(), secureId, "203.0.113.1", {
      requireToken: false,
      skipScanLog: true,
    });
    expect(result.data.status).toBe("error");
  });

  it("reports status error when the scan-risk RPC fails", async () => {
    const db = new FakeSupabaseDB();
    const keyPairId = randomUUID();
    const { secureId } = await issue(db, keyPairId);
    db.setRpcHandler("record_qr_scan", () => ({
      data: null,
      error: { message: "advisory lock timeout" },
    }));

    const result = await verifySecureId(db.asClient(), secureId, "203.0.113.1", {
      requireToken: false,
    });
    expect(result.data.status).toBe("error");
    expect(result.data.message).toMatch(/advisory lock timeout/);
  });

  it("reports not_yet_valid when the tlock round has not been published despite valid_from having passed", async () => {
    const db = new FakeSupabaseDB();
    const keyPairId = randomUUID();
    const { secureId } = await issue(db, keyPairId);
    const row = db.rows("qr_payloads").find((r) => r.secure_id === secureId)!;

    // Re-encrypt the same inner payload with a fake tlock envelope whose
    // unlock time is still in the future, independent of valid_from — this
    // models clock skew / a not-yet-propagated Drand round rather than the
    // issuer's declared validity window.
    const { fakeTlockDecrypt } = await import("../fakes/tlock");
    const decrypted = await fakeTlockDecrypt(row.encrypted_payload);
    const future = new Date(Date.now() + 3_600_000);
    const { ciphertext } = await fakeTlockEncrypt(decrypted, future);
    row.encrypted_payload = ciphertext;

    const timestampBuf = Buffer.alloc(8);
    timestampBuf.writeBigInt64LE(BigInt(row.timestamp));
    const outerData = Buffer.concat([timestampBuf, Buffer.from(ciphertext, "utf-8")]);
    // Outer signature must cover the new ciphertext bytes to still pass that check.
    const kp = db.rows("key_pairs")[0]!;
    row.outer_signature = sign(kp.private_key, outerData).toString("base64");

    const result = await verifySecureId(db.asClient(), secureId, "203.0.113.1", {
      requireToken: false,
      skipScanLog: true,
    });
    expect(result.data.status).toBe("not_yet_valid");
  });

  it("reports tampered when the decrypted inner payload is too short", async () => {
    const db = new FakeSupabaseDB();
    const keyPairId = randomUUID();
    const { secureId, kp } = await issue(db, keyPairId);
    const row = db.rows("qr_payloads").find((r) => r.secure_id === secureId)!;

    const unlockAt = new Date(row.valid_from);
    const { ciphertext } = await fakeTlockEncrypt(Buffer.from("too-short"), unlockAt);
    row.encrypted_payload = ciphertext;

    const timestampBuf = Buffer.alloc(8);
    timestampBuf.writeBigInt64LE(BigInt(row.timestamp));
    const outerData = Buffer.concat([timestampBuf, Buffer.from(ciphertext, "utf-8")]);
    row.outer_signature = sign(kp.privateKeyB64, outerData).toString("base64");

    const result = await verifySecureId(db.asClient(), secureId, "203.0.113.1", {
      requireToken: false,
      skipScanLog: true,
    });
    expect(result.data.status).toBe("tampered");
  });

  it("reports tampered when the stored document_hash no longer matches the signed inner hash", async () => {
    const db = new FakeSupabaseDB();
    const keyPairId = randomUUID();
    const { secureId } = await issue(db, keyPairId);
    const row = db.rows("qr_payloads").find((r) => r.secure_id === secureId)!;
    row.document_hash = "f".repeat(64);

    const result = await verifySecureId(db.asClient(), secureId, "203.0.113.1", {
      requireToken: false,
      skipScanLog: true,
    });
    expect(result.data.status).toBe("tampered");
  });
});
