import { describe, it, expect, vi } from "vitest";
import crypto, { randomUUID } from "node:crypto";
import { FakeDatabase } from "../fakes/database";
import { computeFingerprint, generateKeyPair, hashSHA3, sign, verify } from "../../server/utils/crypto.js";
import { importKey } from "../../server/services/keys";
import { issueScanToken } from "../../server/services/scan-token";

const mockTlockDecrypt = vi.fn();

vi.mock("~~/server/utils/tlock", async () => {
  const fake = await import("../fakes/tlock");
  return {
    tlockEncrypt: fake.fakeTlockEncrypt,
    tlockDecrypt: (...args: [string]) => mockTlockDecrypt(...args),
  };
});

const { generateSignedDocument } = await import("../../server/services/issuer");
const { verifySecureId } = await import("../../server/services/verification");
const { fakeTlockDecrypt, fakeTlockEncrypt } = await import("../fakes/tlock");

async function setupIssuedDoc(overrides: Partial<{ validFromDate: Date; validUntilDate: Date; fileName: string }> = {}) {
  mockTlockDecrypt.mockImplementation((ct: string) => fakeTlockDecrypt(ct));

  const db = new FakeDatabase();
  const kp = await generateKeyPair();
  const keyPairId = randomUUID();
  const fp = computeFingerprint(kp.publicKeyB64);
  db.seed("key_pairs", [
    {
      id: keyPairId,
      name: "conformance-key",
      public_key: kp.publicKeyB64,
      private_key: kp.privateKeyB64,
      fingerprint: fp,
      owner_id: "00000000-0000-0000-0000-000000000000",
      is_default: true,
      revoked_at: null,
      created_at: new Date().toISOString(),
    },
  ]);

  const now = Date.now();
  const fileData = Buffer.from("conformance-document-content");
  const fileName = overrides.fileName ?? "specification.txt";
  const res = await generateSignedDocument(db.asClient(), {
    keyPairId,
    validFromDate: overrides.validFromDate ?? new Date(now - 60_000),
    validUntilDate: overrides.validUntilDate ?? new Date(now + 3_600_000),
    metadata: "v1-conformance",
    signerName: "Dr. Alice",
    signerRole: "Lead Researcher",
    organizationName: "FAST RG",
    signerEmail: "alice@example.edu",
    qrPosition: "bottom-right",
    qrPage: 0,
    qrSize: 30,
    fileData,
    fileName,
    baseUrl: "https://qr.example.edu",
  });

  return { db, kp, fp, secureId: res.data.secure_id, fileData, fileName };
}

describe("conformance: inner & outer binary wire format", () => {
  it("conforms exactly to UUID(16) || Hash(32) || SigLen(2 BE) || InnerSig || FileName(UTF-8)", async () => {
    const { db, kp, secureId, fileData, fileName } = await setupIssuedDoc({
      fileName: "dokumen-résumé-2026.txt",
    });

    const row = db.rows("qr_payloads")[0]!;
    const decrypted = await fakeTlockDecrypt(row.encrypted_payload);

    // 1. UUID bytes (0..16)
    const uuidHex = decrypted.subarray(0, 16).toString("hex");
    expect(uuidHex).toBe(secureId.replace(/-/g, "").toLowerCase());

    // 2. SHA3-256 hash bytes (16..48)
    const innerHashHex = decrypted.subarray(16, 48).toString("hex");
    expect(innerHashHex).toBe(hashSHA3(fileData));
    expect(innerHashHex).toBe(row.document_hash);

    // 3. UInt16BE signature length (48..50)
    const sigLen = decrypted.readUInt16BE(48);
    expect(sigLen).toBeGreaterThanOrEqual(64);
    expect(sigLen).toBeLessThanOrEqual(73); // Max P-256 ASN.1 DER ECDSA length is 72 bytes
    expect(50 + sigLen).toBeLessThanOrEqual(decrypted.length);

    // 4. Inner DER signature verifies over 32-byte raw hash
    const innerSig = decrypted.subarray(50, 50 + sigLen);
    expect(verify(kp.publicKeyB64, decrypted.subarray(16, 48), innerSig)).toBe(true);

    // 5. Trailing UTF-8 filename matches exactly
    const trailingName = decrypted.subarray(50 + sigLen).toString("utf-8");
    expect(trailingName).toBe(fileName);

    // 6. Outer signature covers Int64LE(floor(valid_from/1000)) || UTF-8(encrypted_payload)
    const expectedTs = Math.floor(new Date(row.valid_from).getTime() / 1000);
    expect(row.timestamp).toBe(expectedTs);
    const tsBuf = Buffer.alloc(8);
    tsBuf.writeBigInt64LE(BigInt(row.timestamp));
    const outerData = Buffer.concat([tsBuf, Buffer.from(row.encrypted_payload, "utf-8")]);
    expect(verify(kp.publicKeyB64, outerData, Buffer.from(row.outer_signature, "base64"))).toBe(true);
  });
});

describe("conformance: verification decision table and precedence", () => {
  it("verifies authentic result carries true SHA-256 public_key_fingerprint", async () => {
    const { db, fp, secureId } = await setupIssuedDoc();
    const res = await verifySecureId(db.asClient(), secureId, "198.51.100.1", {
      requireToken: false,
      skipScanLog: true,
    });
    expect(res.data.status).toBe("authentic");
    expect(res.data.public_key_fingerprint).toBe(fp);
  });

  it("precedence: forged outer signature rejects BEFORE invoking tlockDecrypt", async () => {
    const { db, secureId } = await setupIssuedDoc();
    const row = db.rows("qr_payloads")[0]!;
    row.outer_signature = Buffer.alloc(64, 0).toString("base64");

    mockTlockDecrypt.mockClear();
    const res = await verifySecureId(db.asClient(), secureId, "198.51.100.1", {
      requireToken: false,
      skipScanLog: true,
    });

    expect(res.data.status).toBe("tampered");
    expect(mockTlockDecrypt).not.toHaveBeenCalled();
  });

  it("distinguishes Drand service/network outage (status=error) from locked round (status=not_yet_valid)", async () => {
    const { db, secureId } = await setupIssuedDoc();

    mockTlockDecrypt.mockRejectedValueOnce(new Error("ECONNREFUSED api.drand.sh"));
    const outage = await verifySecureId(db.asClient(), secureId, "198.51.100.1", {
      requireToken: false,
      skipScanLog: true,
    });
    expect(outage.data.status).toBe("error");

    mockTlockDecrypt.mockRejectedValueOnce(new Error("too early to decrypt this round"));
    const early = await verifySecureId(db.asClient(), secureId, "198.51.100.1", {
      requireToken: false,
      skipScanLog: true,
    });
    expect(early.data.status).toBe("not_yet_valid");
  });

  it("precedence: replay_blocked happens BEFORE scan-risk recording", async () => {
    const { db, secureId } = await setupIssuedDoc();
    let scanCalled = false;
    db.setRpcHandler("record_qr_scan", () => {
      scanCalled = true;
      return { data: [], error: null };
    });

    const res = await verifySecureId(db.asClient(), secureId, "198.51.100.1", {
      token: "invalid-token",
      requireToken: true,
    });
    expect(res.data.status).toBe("replay_blocked");
    expect(scanCalled).toBe(false);
  });

  it("precedence: tampered document with high clone risk still reports tampered (crypto is source of truth)", async () => {
    const { db, secureId } = await setupIssuedDoc();
    db.rows("qr_payloads")[0]!.document_hash = "0".repeat(64);
    db.setRpcHandler("record_qr_scan", () => ({
      data: [
        {
          scan_count: 10,
          unique_source_count: 5,
          clone_risk_score: 95,
          clone_risk_level: "high",
          cloning_suspected: true,
        },
      ],
      error: null,
    }));

    const res = await verifySecureId(db.asClient(), secureId, "198.51.100.1", {
      requireToken: false,
    });
    expect(res.data.status).toBe("tampered");
  });

  it("rejects cross-document payload substitution even when outer + inner signatures are valid", async () => {
    const { db, kp, secureId } = await setupIssuedDoc();
    const row = db.rows("qr_payloads")[0]!;
    const inner = await fakeTlockDecrypt(row.encrypted_payload);

    // Replace inner UUID with a different valid UUID, re-encrypt and re-sign outer
    const swapped = Buffer.from(inner);
    Buffer.from(randomUUID().replace(/-/g, ""), "hex").copy(swapped, 0, 0, 16);
    const { ciphertext } = await fakeTlockEncrypt(swapped, new Date(row.valid_from));
    row.encrypted_payload = ciphertext;
    const tsBuf = Buffer.alloc(8);
    tsBuf.writeBigInt64LE(BigInt(row.timestamp));
    row.outer_signature = sign(
      kp.privateKeyB64,
      Buffer.concat([tsBuf, Buffer.from(ciphertext, "utf-8")]),
    ).toString("base64");

    const res = await verifySecureId(db.asClient(), secureId, "198.51.100.1", {
      requireToken: false,
      skipScanLog: true,
    });
    expect(res.data.status).toBe("tampered");
  });

  it("importKey returns 422 (never 500) on malformed or non-P-256 PEM", async () => {
    const db = new FakeDatabase();
    const rsa = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
    const rsaPem = rsa.publicKey.export({ type: "spki", format: "pem" }) as string;

    await expect(
      importKey(db.asClient(), { name: "bad-rsa", keyType: "public", pem: rsaPem }),
    ).rejects.toMatchObject({ statusCode: 422 });

    await expect(
      importKey(db.asClient(), { name: "garbage", keyType: "private", pem: "not a pem" }),
    ).rejects.toMatchObject({ statusCode: 422 });
  });

  it("issueScanToken gracefully handles non-numeric and extreme NUXT_VERIFY_TOKEN_TTL_SEC", async () => {
    const prev = process.env.NUXT_VERIFY_TOKEN_TTL_SEC;
    const secureId = randomUUID();
    const db = new FakeDatabase();
    db.seed("qr_payloads", [{ secure_id: secureId }]);

    try {
      for (const badVal of ["not-a-number", "NaN", "Infinity", "-500"]) {
        process.env.NUXT_VERIFY_TOKEN_TTL_SEC = badVal;
        const result = await issueScanToken(db.asClient(), secureId, "198.51.100.1");
        expect(result.found).toBe(true);
        const latest = db.rows("verification_tokens").at(-1)!;
        const expiresMs = new Date(latest.expires_at).getTime();
        expect(Number.isFinite(expiresMs)).toBe(true);
        expect(expiresMs).toBeGreaterThan(Date.now() + 9_000);
        expect(expiresMs).toBeLessThanOrEqual(Date.now() + 3_605_000);
      }
    } finally {
      if (prev === undefined) delete process.env.NUXT_VERIFY_TOKEN_TTL_SEC;
      else process.env.NUXT_VERIFY_TOKEN_TTL_SEC = prev;
    }
  });
});
