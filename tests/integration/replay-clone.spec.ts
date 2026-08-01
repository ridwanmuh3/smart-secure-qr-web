import { describe, it, expect, beforeAll, vi } from "vitest";
import { randomUUID, randomBytes, createHash } from "node:crypto";
import { PDFDocument } from "pdf-lib";
import { FakeSupabaseDB } from "../fakes/supabase";
import { generateKeyPair } from "../../server/utils/crypto.js";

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

describe("replay + clone risk", () => {
  let db: FakeSupabaseDB;
  let keyPairId: string;

  async function issueDocument() {
    keyPairId = randomUUID();
    db = new FakeSupabaseDB();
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
    return result.data.secure_id as string;
  }

  function issueToken(secureId: string, opts: { expired?: boolean; consumed?: boolean } = {}) {
    const rawToken = randomBytes(24).toString("base64url");
    const tokenHash = createHash("sha256").update(rawToken).digest("hex");
    db.rows("verification_tokens").push({
      secure_id: secureId,
      token_hash: tokenHash,
      expires_at: new Date(Date.now() + (opts.expired ? -1000 : 60_000)).toISOString(),
      consumed_at: opts.consumed ? new Date().toISOString() : null,
      source_ip: "",
      source_fingerprint: "test",
    });
    return rawToken;
  }

  it("accepts a valid one-time token exactly once, then blocks replay", async () => {
    const secureId = await issueDocument();
    const token = issueToken(secureId);

    const first = await verifySecureId(db.asClient(), secureId, "203.0.113.1", {
      token,
      skipScanLog: true,
    });
    expect(first.data.status).toBe("authentic");

    const second = await verifySecureId(db.asClient(), secureId, "203.0.113.1", {
      token,
      skipScanLog: true,
    });
    expect(second.data.status).toBe("replay_blocked");
  });

  it("rejects an expired token", async () => {
    const secureId = await issueDocument();
    const token = issueToken(secureId, { expired: true });

    const result = await verifySecureId(db.asClient(), secureId, "203.0.113.1", {
      token,
      skipScanLog: true,
    });
    expect(result.data.status).toBe("replay_blocked");
  });

  it("rejects an already-consumed token", async () => {
    const secureId = await issueDocument();
    const token = issueToken(secureId, { consumed: true });

    const result = await verifySecureId(db.asClient(), secureId, "203.0.113.1", {
      token,
      skipScanLog: true,
    });
    expect(result.data.status).toBe("replay_blocked");
  });

  it("rejects a missing token when one is required", async () => {
    const secureId = await issueDocument();
    const result = await verifySecureId(db.asClient(), secureId, "203.0.113.1", {
      skipScanLog: true,
    });
    expect(result.data.status).toBe("replay_blocked");
  });

  it("rejects a malformed token", async () => {
    const secureId = await issueDocument();
    const result = await verifySecureId(db.asClient(), secureId, "203.0.113.1", {
      token: "bad chars !!",
      skipScanLog: true,
    });
    expect(result.data.status).toBe("replay_blocked");
  });

  it("returns status cloned when clone risk is high", async () => {
    const secureId = await issueDocument();
    db.setRpcHandler("record_qr_scan", () => ({
      data: [
        {
          scan_count: 9,
          unique_source_count: 5,
          clone_risk_score: 91,
          clone_risk_level: "high",
          cloning_suspected: true,
        },
      ],
      error: null,
    }));

    const result = await verifySecureId(db.asClient(), secureId, "203.0.113.1", {
      requireToken: false,
    });
    expect(result.data.status).toBe("cloned");
    expect(result.data.clone_risk_score).toBe(91);
  });

  it("skipScanLog:true does not call the scan-risk RPC", async () => {
    const secureId = await issueDocument();
    let rpcCalled = false;
    db.setRpcHandler("record_qr_scan", () => {
      rpcCalled = true;
      return { data: [{ scan_count: 1, unique_source_count: 1, clone_risk_score: 0, clone_risk_level: "low", cloning_suspected: false }], error: null };
    });

    await verifySecureId(db.asClient(), secureId, "203.0.113.1", {
      requireToken: false,
      skipScanLog: true,
    });
    expect(rpcCalled).toBe(false);
  });
});
