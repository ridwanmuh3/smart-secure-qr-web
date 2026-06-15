import { describe, it, before } from "node:test";
import assert from "node:assert/strict";
import { randomBytes, randomUUID } from "node:crypto";
import { PDFDocument } from "pdf-lib";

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
} from "../server/utils/crypto.js";
import {
  generateQRBase64,
  generateQRBuffer,
  readQRFromImage,
  buildVerifyURL,
} from "../server/utils/qr.js";
import {
  embedQRInPDF,
  extractSecureIdFromPDF,
} from "../server/utils/pdf.js";
import { tlockEncrypt, tlockDecrypt } from "../server/utils/tlock.js";
import {
  isValidUuid,
  isValidToken,
  normalizeScanSource,
  fingerprintScanSource,
} from "../server/utils/security.js";
import { resolveSupabaseConfig } from "../server/utils/supabase.js";
import { classifyDatabaseError } from "../server/utils/database.js";
import { validateSignerProfile } from "../shared/utils/signer-profile.js";

// ─── Helpers ───

async function createDummyPDF(): Promise<Buffer> {
  const pdf = await PDFDocument.create();
  pdf.addPage([595, 842]);
  return Buffer.from(await pdf.save());
}

async function buildInnerPayload(
  hashBytes: Buffer,
  privateKeyB64: string,
  fileName: string,
  secureId: string,
): Promise<Buffer> {
  const innerSig = await sign(privateKeyB64, hashBytes);
  const uuidBytes = Buffer.from(secureId.replace(/-/g, ""), "hex");
  const sigLenBuf = Buffer.alloc(2);
  sigLenBuf.writeUInt16BE(innerSig.length);
  return Buffer.concat([
    uuidBytes,
    hashBytes,
    sigLenBuf,
    innerSig,
    Buffer.from(fileName, "utf-8"),
  ]);
}

// ─── Supabase ───

describe("supabase: server configuration", () => {
  it("accepts current secret key name", () => {
    assert.deepEqual(
      resolveSupabaseConfig({
        SUPABASE_URL: "https://example.supabase.co",
        SUPABASE_SECRET_KEY: "sb_secret_current-key",
      }),
      {
        url: "https://example.supabase.co",
        serviceKey: "sb_secret_current-key",
      },
    );
  });

  it("accepts legacy service-role key name", () => {
    assert.deepEqual(
      resolveSupabaseConfig({
        SUPABASE_URL: "https://example.supabase.co",
        SUPABASE_SERVICE_ROLE_KEY: "service-role-key",
      }),
      {
        url: "https://example.supabase.co",
        serviceKey: "service-role-key",
      },
    );
  });

  it("prefers current secret key during legacy key rotation", () => {
    assert.deepEqual(
      resolveSupabaseConfig({
        SUPABASE_URL: "https://example.supabase.co",
        SUPABASE_SECRET_KEY: "sb_secret_current-key",
        SUPABASE_SERVICE_KEY: "legacy-key",
        SUPABASE_SERVICE_ROLE_KEY: "standard-key",
      }),
      {
        url: "https://example.supabase.co",
        serviceKey: "sb_secret_current-key",
      },
    );
  });
});

describe("database: error classification", () => {
  it("reports missing migration as service unavailable", () => {
    assert.deepEqual(
      classifyDatabaseError(
        {
          code: "PGRST204",
          message:
            "Could not find the 'public_key' column of 'qr_payloads' in the schema cache",
        },
        "create document",
      ),
      {
        statusCode: 503,
        message:
          "Database schema is outdated for create document. Apply Supabase migrations 001-009 in order.",
      },
    );
  });

  it("reports RLS failure as server credential error", () => {
    assert.deepEqual(
      classifyDatabaseError(
        {
          code: "42501",
          message:
            "new row violates row-level security policy for table qr_payloads",
        },
        "create document",
      ),
      {
        statusCode: 503,
        message:
          "Supabase server credential lacks service-role access for create document.",
      },
    );
  });

  it("keeps unknown database failures out of 400 responses", () => {
    assert.deepEqual(
      classifyDatabaseError(
        { code: "XX000", message: "unexpected database failure" },
        "create document",
      ),
      {
        statusCode: 500,
        message:
          "Database operation failed while trying to create document (code XX000).",
      },
    );
  });

  it("reports not-null failures as incomplete migration state", () => {
    assert.deepEqual(
      classifyDatabaseError(
        {
          code: "23502",
          message:
            'null value in column "public_key" violates not-null constraint',
        },
        "create document",
      ),
      {
        statusCode: 503,
        message:
          "Database schema or existing data is inconsistent for create document. Apply Supabase migrations 001-009 in order and verify migration 009 completed.",
      },
    );
  });

  it("reports invalid Supabase credential as service unavailable", () => {
    assert.deepEqual(
      classifyDatabaseError(
        {
          code: "PGRST301",
          message: "No suitable key or wrong key type",
        },
        "create document",
      ),
      {
        statusCode: 503,
        message:
          "Supabase server credential is invalid for create document. Configure a secret or service-role key.",
      },
    );
  });

  it("reports Supabase network failures as service unavailable", () => {
    assert.deepEqual(
      classifyDatabaseError(
        { message: "TypeError: fetch failed" },
        "create document",
      ),
      {
        statusCode: 503,
        message:
          "Supabase is unreachable while trying to create document.",
      },
    );
  });
});

// ─── Signer profile ───

describe("signer profile: validation", () => {
  it("accepts blank and complete profiles", () => {
    assert.equal(
      validateSignerProfile({
        name: "",
        role: "",
        organization: "",
        email: "",
      }),
      null,
    );
    assert.equal(
      validateSignerProfile({
        name: "Jane Doe",
        role: "Department Head",
        organization: "Example University",
        email: "jane.doe@example.edu",
      }),
      null,
    );
  });

  it("rejects invalid email and oversized fields", () => {
    assert.equal(
      validateSignerProfile({
        name: "Jane Doe",
        role: "",
        organization: "",
        email: "invalid-email",
      }),
      "signer_email is invalid",
    );
    assert.equal(
      validateSignerProfile({
        name: "x".repeat(161),
        role: "",
        organization: "",
        email: "",
      }),
      "signer_name is too long (max 160 characters)",
    );
  });
});

// ─── crypto ───

describe("crypto: hashSHA3", () => {
  it("produces deterministic 64-char hex digest", () => {
    const data = Buffer.from("hello world");
    const h1 = hashSHA3(data);
    const h2 = hashSHA3(data);
    assert.equal(h1, h2);
    assert.match(h1, /^[0-9a-f]{64}$/);
  });

  it("different inputs produce different digests", () => {
    assert.notEqual(
      hashSHA3(Buffer.from("a")),
      hashSHA3(Buffer.from("b")),
    );
  });

  it("single bit flip changes digest (avalanche)", () => {
    const a = Buffer.from("hello world");
    const b = Buffer.from("hello worle"); // last byte flipped
    assert.notEqual(hashSHA3(a), hashSHA3(b));
  });
});

describe("crypto: generateKeyPair", () => {
  it("returns base64 public + private keys of correct shape", async () => {
    const kp = await generateKeyPair();
    assert.ok(kp.publicKeyB64.length > 0);
    assert.ok(kp.privateKeyB64.length > 0);
    // Raw uncompressed P-256 public key = 65 bytes (0x04 || x || y)
    const rawPub = Buffer.from(kp.publicKeyB64, "base64");
    assert.equal(rawPub.length, 65);
    assert.equal(rawPub[0], 0x04);
  });

  it("produces distinct key pairs on subsequent calls", async () => {
    const a = await generateKeyPair();
    const b = await generateKeyPair();
    assert.notEqual(a.publicKeyB64, b.publicKeyB64);
    assert.notEqual(a.privateKeyB64, b.privateKeyB64);
  });
});

describe("crypto: sign / verify", () => {
  let kp: KeyPair;
  const data = Buffer.from("document-hash-placeholder");

  before(async () => {
    kp = await generateKeyPair();
  });

  it("verifies a valid signature", async () => {
    const sig = await sign(kp.privateKeyB64, data);
    assert.equal(await verify(kp.publicKeyB64, data, sig), true);
  });

  it("rejects a tampered message", async () => {
    const sig = await sign(kp.privateKeyB64, data);
    const tampered = Buffer.from("document-hash-tampered!!!");
    assert.equal(await verify(kp.publicKeyB64, tampered, sig), false);
  });

  it("rejects a signature from a different key", async () => {
    const other = await generateKeyPair();
    const sig = await sign(other.privateKeyB64, data);
    assert.equal(await verify(kp.publicKeyB64, data, sig), false);
  });

  it("rejects a truncated signature", async () => {
    const sig = await sign(kp.privateKeyB64, data);
    const short = sig.subarray(0, sig.length - 4);
    assert.equal(await verify(kp.publicKeyB64, data, short), false);
  });
});

describe("crypto: fingerprint + PEM roundtrip", () => {
  let kp: KeyPair;

  before(async () => {
    kp = await generateKeyPair();
  });

  it("computes an 8-char fingerprint", () => {
    const fp = computeFingerprint(kp.publicKeyB64);
    assert.equal(fp.length, 8);
    assert.match(fp, /^[0-9a-f]{8}$/);
  });

  it("public key PEM roundtrip preserves value", () => {
    const pem = publicKeyToPEM(kp.publicKeyB64);
    assert.match(pem, /BEGIN PUBLIC KEY/);
    const { publicKeyB64 } = importPublicKeyPEM(pem);
    assert.equal(publicKeyB64, kp.publicKeyB64);
  });

  it("private key PEM roundtrip preserves value + verifies", async () => {
    const pem = privateKeyToPEM(kp.privateKeyB64);
    assert.match(pem, /BEGIN PRIVATE KEY/);
    const imported = importPrivateKeyPEM(pem);
    assert.equal(imported.publicKeyB64, kp.publicKeyB64);

    const msg = Buffer.from("roundtrip-check");
    const sig = await sign(imported.privateKeyB64, msg);
    assert.equal(await verify(kp.publicKeyB64, msg, sig), true);
  });
});

// ─── QR ───

describe("qr: generate + decode", () => {
  it("generateQRBase64 returns a PNG data URL", async () => {
    const url = await generateQRBase64("hello");
    assert.ok(url.startsWith("data:image/png;base64,"));
  });

  it("generateQRBuffer → readQRFromImage roundtrip", async () => {
    const content = `https://example.test/r/${randomUUID()}`;
    const png = await generateQRBuffer(content);
    const decoded = await readQRFromImage(png);
    assert.equal(decoded, content);
  });

  it("readQRFromImage returns null for images without QR", async () => {
    // 10x10 solid white PNG via sharp-compatible buffer.
    const sharp = (await import("sharp")).default;
    const blank = await sharp({
      create: {
        width: 32,
        height: 32,
        channels: 3,
        background: { r: 255, g: 255, b: 255 },
      },
    })
      .png()
      .toBuffer();
    const res = await readQRFromImage(blank);
    assert.equal(res, null);
  });

  it("buildVerifyURL appends /r/:id when base URL set", () => {
    const prev = process.env.NUXT_PUBLIC_BASE_URL;
    process.env.NUXT_PUBLIC_BASE_URL = "https://qr.test";
    try {
      assert.equal(
        buildVerifyURL("abc-123"),
        "https://qr.test/r/abc-123",
      );
    } finally {
      if (prev === undefined) delete process.env.NUXT_PUBLIC_BASE_URL;
      else process.env.NUXT_PUBLIC_BASE_URL = prev;
    }
  });

  it("buildVerifyURL falls back to bare id when base URL missing", () => {
    const prev = process.env.NUXT_PUBLIC_BASE_URL;
    delete process.env.NUXT_PUBLIC_BASE_URL;
    try {
      assert.equal(buildVerifyURL("abc-123"), "abc-123");
    } finally {
      if (prev !== undefined) process.env.NUXT_PUBLIC_BASE_URL = prev;
    }
  });
});

// ─── PDF ───

describe("pdf: embed + extract secure_id", () => {
  let pdfBytes: Buffer;
  let qrPng: Buffer;

  before(async () => {
    pdfBytes = await createDummyPDF();
    qrPng = await generateQRBuffer("https://example.test/r/id");
  });

  it("embedQRInPDF stores secure_id in metadata", async () => {
    const secureId = randomUUID();
    const out = await embedQRInPDF(pdfBytes, qrPng, {
      position: "bottom-right",
      page: 0,
      sizeMM: 30,
      secureId,
    });
    const extracted = await extractSecureIdFromPDF(out);
    assert.equal(extracted, secureId);
  });

  it("extractSecureIdFromPDF returns null when absent", async () => {
    const extracted = await extractSecureIdFromPDF(pdfBytes);
    assert.equal(extracted, null);
  });

  it("extractSecureIdFromPDF returns null for invalid input", async () => {
    const extracted = await extractSecureIdFromPDF(Buffer.from("not a pdf"));
    assert.equal(extracted, null);
  });

  it("embed supports all four corner positions", async () => {
    for (const position of [
      "top-left",
      "top-right",
      "bottom-left",
      "bottom-right",
    ]) {
      const out = await embedQRInPDF(pdfBytes, qrPng, {
        position,
        page: 0,
        sizeMM: 20,
        secureId: randomUUID(),
      });
      assert.ok(out.length > 0);
    }
  });
});

// ─── Inner/Outer payload parsing (matches verify.post.ts parser) ───

describe("payload: inner payload pack + parse", () => {
  let kp: KeyPair;

  before(async () => {
    kp = await generateKeyPair();
  });

  it("parser extracts hash + sig that verify against public key", async () => {
    const secureId = randomUUID();
    const fileName = "doc.pdf";
    const hashBytes = Buffer.from(hashSHA3(Buffer.from("file-body")), "hex");
    const payload = await buildInnerPayload(
      hashBytes,
      kp.privateKeyB64,
      fileName,
      secureId,
    );

    assert.ok(payload.length >= 50, "payload must be >= 50 bytes");

    const innerHash = payload.subarray(16, 48);
    const sigLen = payload.readUInt16BE(48);
    const innerSig = payload.subarray(50, 50 + sigLen);
    const fileNameOut = payload.subarray(50 + sigLen).toString("utf-8");

    assert.equal(innerHash.toString("hex"), hashBytes.toString("hex"));
    assert.equal(fileNameOut, fileName);
    assert.equal(await verify(kp.publicKeyB64, innerHash, innerSig), true);
  });
});

// ─── security helpers ───

describe("security: isValidUuid", () => {
  it("accepts a canonical UUID", () => {
    assert.equal(isValidUuid(randomUUID()), true);
  });
  it("rejects empty and malformed strings", () => {
    assert.equal(isValidUuid(""), false);
    assert.equal(isValidUuid("not-a-uuid"), false);
    assert.equal(isValidUuid("123"), false);
  });
});

describe("security: isValidToken", () => {
  it("accepts base64url token ≥ 16 chars", () => {
    const tok = randomBytes(24).toString("base64url");
    assert.equal(isValidToken(tok), true);
  });
  it("rejects short, long, and invalid-charset tokens", () => {
    assert.equal(isValidToken("short"), false);
    assert.equal(isValidToken("a".repeat(200)), false);
    assert.equal(isValidToken("bad chars !!"), false);
  });
});

describe("security: scan source fingerprint", () => {
  it("normalizes IPv4 source to /24 prefix", () => {
    assert.equal(normalizeScanSource("::ffff:192.168.10.25"), "192.168.10.0/24");
  });

  it("produces stable fingerprint per secure_id and source", () => {
    const secureId = randomUUID();
    const a = fingerprintScanSource(secureId, "203.0.113.10");
    const b = fingerprintScanSource(secureId, "203.0.113.20");
    const c = fingerprintScanSource(randomUUID(), "203.0.113.10");

    assert.equal(a, b);
    assert.notEqual(a, c);
    assert.match(a, /^[0-9a-f]{64}$/);
  });
});

// ─── tlock (network-gated) ───
//
// Hits the public Drand network. Skipped by default — enable with TLOCK_ONLINE=1.
// Encrypt/decrypt roundtrip takes ~35s (waits for round to pass).

describe("tlock: encrypt + decrypt roundtrip (network)", { skip: process.env.TLOCK_ONLINE !== "1" }, () => {
  it("ciphertext decrypts back to plaintext after unlock time passes", async () => {
    const msg = Buffer.from("tlock-roundtrip-" + randomUUID());
    const unlock = new Date(Date.now() + 5_000);
    const { ciphertext, round } = await tlockEncrypt(msg, unlock);
    assert.ok(typeof ciphertext === "string" && ciphertext.length > 0);
    assert.ok(round > 0);

    // Wait for the Drand round to pass (+buffer for network jitter).
    await new Promise((r) => setTimeout(r, 10_000));

    const plaintext = await tlockDecrypt(ciphertext);
    assert.equal(plaintext.toString("utf-8"), msg.toString("utf-8"));
  });
});
