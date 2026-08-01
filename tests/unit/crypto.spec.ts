import { describe, it, beforeAll, expect } from "vitest";
import { randomUUID } from "node:crypto";
import {
  hashSHA3,
  generateKeyPair,
  sign,
  verify,
  computeFingerprint,
  publicKeyToPEM,
  privateKeyToPEM,
  importPublicKeyPEM,
  importPrivateKeyPEM,
  type KeyPair,
} from "../../server/utils/crypto.js";

describe("crypto: hashSHA3", () => {
  it("produces deterministic 64-char hex digest", () => {
    const data = Buffer.from("hello world");
    const h1 = hashSHA3(data);
    const h2 = hashSHA3(data);
    expect(h1).toBe(h2);
    expect(h1).toMatch(/^[0-9a-f]{64}$/);
  });

  it("different inputs produce different digests", () => {
    expect(hashSHA3(Buffer.from("a"))).not.toBe(hashSHA3(Buffer.from("b")));
  });

  it("single bit flip changes digest (avalanche)", () => {
    const a = Buffer.from("hello world");
    const b = Buffer.from("hello worle"); // last byte flipped
    expect(hashSHA3(a)).not.toBe(hashSHA3(b));
  });

  it("hashes large buffers across multiple chunk boundaries", () => {
    // chunkSize is 64KB internally; cross several boundaries.
    const data = Buffer.alloc(64 * 1024 * 3 + 17, 7);
    const h = hashSHA3(data);
    expect(h).toMatch(/^[0-9a-f]{64}$/);
    expect(h).toBe(hashSHA3(Buffer.from(data)));
  });
});

describe("crypto: generateKeyPair", () => {
  it("returns base64 public + private keys of correct shape", async () => {
    const kp = await generateKeyPair();
    expect(kp.publicKeyB64.length > 0).toBeTruthy();
    expect(kp.privateKeyB64.length > 0).toBeTruthy();
    // Raw uncompressed P-256 public key = 65 bytes (0x04 || x || y)
    const rawPub = Buffer.from(kp.publicKeyB64, "base64");
    expect(rawPub.length).toBe(65);
    expect(rawPub[0]).toBe(0x04);
  });

  it("produces distinct key pairs on subsequent calls", async () => {
    const a = await generateKeyPair();
    const b = await generateKeyPair();
    expect(a.publicKeyB64).not.toBe(b.publicKeyB64);
    expect(a.privateKeyB64).not.toBe(b.privateKeyB64);
  });
});

describe("crypto: sign / verify", () => {
  let kp: KeyPair;
  const data = Buffer.from("document-hash-placeholder");

  beforeAll(async () => {
    kp = await generateKeyPair();
  });

  it("verifies a valid signature", async () => {
    const sig = await sign(kp.privateKeyB64, data);
    expect(await verify(kp.publicKeyB64, data, sig)).toBe(true);
  });

  it("rejects a tampered message", async () => {
    const sig = await sign(kp.privateKeyB64, data);
    const tampered = Buffer.from("document-hash-tampered!!!");
    expect(await verify(kp.publicKeyB64, tampered, sig)).toBe(false);
  });

  it("rejects a signature from a different key", async () => {
    const other = await generateKeyPair();
    const sig = await sign(other.privateKeyB64, data);
    expect(await verify(kp.publicKeyB64, data, sig)).toBe(false);
  });

  it("rejects a truncated signature", async () => {
    const sig = await sign(kp.privateKeyB64, data);
    const short = sig.subarray(0, sig.length - 4);
    expect(await verify(kp.publicKeyB64, data, short)).toBe(false);
  });

  // Regression test for a real bug: verify.post.ts checked
  // `if (!ecdsaVerify(pk, data, sig))` without awaiting. A Promise is
  // always truthy, so `!Promise` was always false — every signature,
  // valid or forged, was accepted. sign/verify must be synchronous so
  // an unawaited boolean check still behaves correctly.
  it("sign/verify are synchronous (not Promises) so unawaited boolean checks are safe", async () => {
    const sig = sign(kp.privateKeyB64, data);
    expect(sig).not.toBeInstanceOf(Promise);

    const forged = Buffer.from(sig).fill(0);
    const result = verify(kp.publicKeyB64, data, forged);
    expect(result).not.toBeInstanceOf(Promise);
    expect(!result).toBe(true);
  });
});

describe("crypto: fingerprint + PEM roundtrip", () => {
  let kp: KeyPair;

  beforeAll(async () => {
    kp = await generateKeyPair();
  });

  it("computes an 8-char fingerprint", () => {
    const fp = computeFingerprint(kp.publicKeyB64);
    expect(fp.length).toBe(8);
    expect(fp).toMatch(/^[0-9a-f]{8}$/);
  });

  it("public key PEM roundtrip preserves value", () => {
    const pem = publicKeyToPEM(kp.publicKeyB64);
    expect(pem).toMatch(/BEGIN PUBLIC KEY/);
    const { publicKeyB64 } = importPublicKeyPEM(pem);
    expect(publicKeyB64).toBe(kp.publicKeyB64);
  });

  it("private key PEM roundtrip preserves value + verifies", async () => {
    const pem = privateKeyToPEM(kp.privateKeyB64);
    expect(pem).toMatch(/BEGIN PRIVATE KEY/);
    const imported = importPrivateKeyPEM(pem);
    expect(imported.publicKeyB64).toBe(kp.publicKeyB64);

    const msg = Buffer.from("roundtrip-check");
    const sig = await sign(imported.privateKeyB64, msg);
    expect(await verify(kp.publicKeyB64, msg, sig)).toBe(true);
  });
});

// ─── Inner/Outer payload parsing (matches server/services/verification.ts parser) ───

describe("payload: inner payload pack + parse", () => {
  let kp: KeyPair;

  beforeAll(async () => {
    kp = await generateKeyPair();
  });

  it("parser extracts hash + sig that verify against public key", async () => {
    const secureId = randomUUID();
    const fileName = "doc.pdf";
    const hashBytes = Buffer.from(hashSHA3(Buffer.from("file-body")), "hex");

    const innerSig = await sign(kp.privateKeyB64, hashBytes);
    const uuidBytes = Buffer.from(secureId.replace(/-/g, ""), "hex");
    const sigLenBuf = Buffer.alloc(2);
    sigLenBuf.writeUInt16BE(innerSig.length);
    const payload = Buffer.concat([
      uuidBytes,
      hashBytes,
      sigLenBuf,
      innerSig,
      Buffer.from(fileName, "utf-8"),
    ]);

    expect(payload.length >= 50).toBeTruthy();

    const innerHash = payload.subarray(16, 48);
    const sigLen = payload.readUInt16BE(48);
    const parsedSig = payload.subarray(50, 50 + sigLen);
    const fileNameOut = payload.subarray(50 + sigLen).toString("utf-8");

    expect(innerHash.toString("hex")).toBe(hashBytes.toString("hex"));
    expect(fileNameOut).toBe(fileName);
    expect(await verify(kp.publicKeyB64, innerHash, parsedSig)).toBe(true);
  });
});
