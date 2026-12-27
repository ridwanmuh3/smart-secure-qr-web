import { describe, it, expect, vi } from "vitest";
import { randomUUID } from "node:crypto";
import { PDFDocument } from "pdf-lib";
import { FakeDatabase } from "../fakes/database";
import {
  generateKeyPair,
  sign,
  verify,
  importPublicKeyPEM,
  importPrivateKeyPEM,
  publicKeyToPEM,
} from "../../server/utils/crypto.js";
import {
  normalizeScanSource,
  fingerprintScanSource,
  parseSecureId,
  isValidUuid,
  isValidToken,
  sanitizeFilenameSegment,
} from "../../server/utils/security.js";
import { embedQRInPDF, extractSecureIdFromPDF } from "../../server/utils/pdf.js";
import { generateQRBuffer, readQRFromImage } from "../../server/utils/qr.js";
import { validateSignerProfile } from "../../shared/utils/signer-profile.js";
import { verifyPassword, validateAuthEmail, validateAuthPassword } from "../../server/utils/auth.js";
import { splitSqlStatements } from "../../scripts/db-migrate";
import { createCloneRiskState, stepRecordQrScan } from "../helpers/clone-risk-model";
import { SeededPRNG, getFuzzConfig } from "./prng";

vi.mock("~~/server/utils/tlock", async () => {
  const fake = await import("../fakes/tlock");
  return {
    tlockEncrypt: fake.fakeTlockEncrypt,
    tlockDecrypt: fake.fakeTlockDecrypt,
  };
});

const { generateSignedDocument } = await import("../../server/services/issuer");
const { verifySecureId } = await import("../../server/services/verification");
const { fakeTlockDecrypt, fakeTlockEncrypt } = await import("../fakes/tlock");

describe("fuzzing: inner payload binary parser & cryptographic verifier", () => {
  it("never crashes and never accepts any mutated inner payload across seeded mutations", async () => {
    const { seed, iterations } = getFuzzConfig(150);
    const rng = new SeededPRNG(seed);

    const db = new FakeDatabase();
    const kp = await generateKeyPair();
    const keyPairId = randomUUID();
    db.seed("key_pairs", [
      {
        id: keyPairId,
        name: "fuzz-key",
        public_key: kp.publicKeyB64,
        private_key: kp.privateKeyB64,
        fingerprint: "cafebabe",
        owner_id: "00000000-0000-0000-0000-000000000000",
        is_default: true,
        revoked_at: null,
        created_at: new Date().toISOString(),
      },
    ]);

    const now = Date.now();
    const issued = await generateSignedDocument(db.asClient(), {
      keyPairId,
      validFromDate: new Date(now - 60_000),
      validUntilDate: new Date(now + 3_600_000),
      metadata: "",
      signerName: "",
      signerRole: "",
      organizationName: "",
      signerEmail: "",
      qrPosition: "bottom-right",
      qrPage: 0,
      qrSize: 30,
      fileData: Buffer.from("original-signed-body"),
      fileName: "report.txt",
      baseUrl: "https://fuzz.test",
    });

    const secureId = issued.data.secure_id;
    const baseRow = { ...db.rows("qr_payloads")[0]! };
    const validInner = await fakeTlockDecrypt(baseRow.encrypted_payload);

    for (let i = 0; i < iterations; i++) {
      // Half structure-aware mutations of validInner, half pure random bytes
      const mutatedInner = rng.bool(0.75) ? rng.mutateBuffer(validInner) : rng.bytes(0, 256);
      if (mutatedInner.equals(validInner)) continue;

      const { ciphertext } = await fakeTlockEncrypt(mutatedInner, new Date(baseRow.valid_from));
      const tsBuf = Buffer.alloc(8);
      tsBuf.writeBigInt64LE(BigInt(baseRow.timestamp));
      const outerSig = sign(
        kp.privateKeyB64,
        Buffer.concat([tsBuf, Buffer.from(ciphertext, "utf-8")]),
      ).toString("base64");

      db.seed("qr_payloads", [
        {
          ...baseRow,
          encrypted_payload: ciphertext,
          outer_signature: outerSig,
        },
      ]);

      const res = await verifySecureId(db.asClient(), secureId, "198.51.100.1", {
        requireToken: false,
        skipScanLog: true,
      });

      expect(
        res.data.status,
        `seed=${seed} iter=${i}: mutated inner payload must be rejected as tampered`,
      ).toBe("tampered");
    }
  });
});

describe("fuzzing: ECDSA P-256 verification and PEM parsers", () => {
  it("verify() never throws and never falsely accepts random keys/signatures", async () => {
    const { seed, iterations } = getFuzzConfig(400);
    const rng = new SeededPRNG(seed);
    const kp = await generateKeyPair();
    const validPem = publicKeyToPEM(kp.publicKeyB64);

    for (let i = 0; i < iterations; i++) {
      const msg = rng.bytes(0, 128);
      const randSig = rng.bytes(0, 96);
      const randPub = rng.bytes(0, 96).toString("base64");

      expect(verify(kp.publicKeyB64, msg, randSig)).toBe(false);
      expect(verify(randPub, msg, randSig)).toBe(false);

      // Mutated PEM must either throw cleanly or return a valid 65-byte uncompressed P-256 key
      const mutatedPem = rng.mutateBuffer(Buffer.from(validPem, "utf-8")).toString("utf-8");
      if (mutatedPem !== validPem) {
        try {
          const parsed = importPublicKeyPEM(mutatedPem);
          const raw = Buffer.from(parsed.publicKeyB64, "base64");
          expect(raw.length).toBe(65);
          expect(raw[0]).toBe(0x04);
        } catch (err) {
          expect(err).toBeInstanceOf(Error);
        }
      }

      expect(() => importPrivateKeyPEM(rng.asciiString(0, 200))).toThrow();
    }
  });
});

describe("fuzzing: network/security parsers & metamorphic IPv6 equivalence", () => {
  function formatIPv6Compressed(groups: number[]): string {
    // Find longest run of zeros (RFC 5952)
    let bestStart = -1;
    let bestLen = 0;
    let curStart = -1;
    let curLen = 0;
    for (let i = 0; i < 8; i++) {
      if (groups[i] === 0) {
        if (curStart === -1) curStart = i;
        curLen++;
        if (curLen > bestLen) {
          bestStart = curStart;
          bestLen = curLen;
        }
      } else {
        curStart = -1;
        curLen = 0;
      }
    }
    if (bestLen >= 2) {
      const left = groups.slice(0, bestStart).map((g) => g.toString(16)).join(":");
      const right = groups.slice(bestStart + bestLen).map((g) => g.toString(16)).join(":");
      return `${left}::${right}`;
    }
    return groups.map((g) => g.toString(16)).join(":");
  }

  it("metamorphic property: any valid IPv6 address in full, padded, uppercase, and compressed forms yields identical /48 and fingerprint", () => {
    const { seed, iterations } = getFuzzConfig(1_000);
    const rng = new SeededPRNG(seed);
    const docId = randomUUID();

    for (let i = 0; i < iterations; i++) {
      const groups = Array.from({ length: 8 }, () =>
        rng.bool(0.35) ? 0 : rng.int(0, 0xffff),
      );
      // Avoid IPv4-mapped special case here (tested separately)
      if (groups[0] === 0 && groups[1] === 0 && groups[2] === 0 && groups[3] === 0 && groups[4] === 0 && groups[5] === 0xffff) {
        groups[0] = 0x2001;
      }

      const fullPadded = groups.map((g) => g.toString(16).padStart(4, "0")).join(":");
      const fullUpper = fullPadded.toUpperCase();
      const compressed = formatIPv6Compressed(groups);

      const n1 = normalizeScanSource(fullPadded);
      const n2 = normalizeScanSource(fullUpper);
      const n3 = normalizeScanSource(compressed);

      expect(n1, `seed=${seed} iter=${i}`).toBe(n2);
      expect(n1, `seed=${seed} iter=${i}`).toBe(n3);
      expect(n1).toBe(`${groups[0]!.toString(16)}:${groups[1]!.toString(16)}:${groups[2]!.toString(16)}::/48`);

      expect(fingerprintScanSource(docId, fullPadded)).toBe(fingerprintScanSource(docId, compressed));
    }
  });

  it("security validators & sanitizers survive arbitrary strings and resist ReDoS", () => {
    const { seed, iterations } = getFuzzConfig(1_000);
    const rng = new SeededPRNG(seed);

    for (let i = 0; i < iterations; i++) {
      const s = rng.asciiString(0, 256);
      const parsed = parseSecureId(s);
      expect(typeof parsed).toBe("string");
      expect(typeof isValidUuid(s)).toBe("boolean");
      expect(typeof isValidToken(s)).toBe("boolean");
      expect(typeof normalizeScanSource(s)).toBe("string");

      const safe = sanitizeFilenameSegment(s);
      expect(safe.length).toBeGreaterThan(0);
      expect(safe.length).toBeLessThanOrEqual(64);
      expect(safe).not.toMatch(/[\r\n\0"\\/;]/);
    }

    // ReDoS latency check on 50KB pathological inputs
    const start = performance.now();
    const evilUrl = "/verify/".repeat(6000) + "-".repeat(10000);
    parseSecureId(evilUrl);
    isValidUuid("0".repeat(50_000));
    isValidToken("a".repeat(50_000) + "!");
    validateSignerProfile({
      name: "x".repeat(100),
      role: "x".repeat(100),
      organization: "x".repeat(100),
      email: "a".repeat(300) + "@",
    });
    expect(performance.now() - start).toBeLessThan(100);
  });
});

describe("fuzzing: PDF, QR image decoder, signer profile, and SQL splitter", () => {
  it(
    "extractSecureIdFromPDF and readQRFromImage never throw on arbitrary/corrupted buffers",
    async () => {
      const { seed, iterations } = getFuzzConfig(50);
      const rng = new SeededPRNG(seed);

    const pdf = await PDFDocument.create();
    pdf.addPage([595, 842]);
    const validPdf = Buffer.from(await pdf.save());
    const validQr = await generateQRBuffer(`https://fuzz.test/r/${randomUUID()}`);

    for (let i = 0; i < iterations; i++) {
      const badPdf = rng.bool(0.5) ? rng.mutateBuffer(validPdf) : rng.bytes(0, 512);
      const extracted = await extractSecureIdFromPDF(badPdf);
      expect(extracted === null || typeof extracted === "string").toBe(true);

      const badImg = rng.bool(0.5) ? rng.mutateBuffer(validQr) : rng.bytes(0, 512);
      const decoded = await readQRFromImage(badImg);
      expect(decoded === null || typeof decoded === "string").toBe(true);
    }

    // embedQRInPDF handles extreme numeric parameters cleanly
    const id = randomUUID();
    const embedded = await embedQRInPDF(validPdf, validQr, {
      position: "unknown-pos",
      page: Number.NaN,
      sizeMM: -999,
      secureId: id,
    });
    expect(await extractSecureIdFromPDF(embedded)).toBe(id);

    // 0-page raw PDF must throw a clean error
    const zeroPagePdf = Buffer.from(
      "%PDF-1.4\n" +
        "1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n" +
        "2 0 obj << /Type /Pages /Kids [] /Count 0 >> endobj\n" +
        "xref\n0 3\n0000000000 65535 f \n0000000009 00000 n \n0000000058 00000 n \n" +
        "trailer << /Size 3 /Root 1 0 R >>\nstartxref\n110\n%%EOF\n",
      "ascii",
    );
    await expect(
      embedQRInPDF(zeroPagePdf, validQr, {
        position: "bottom-right",
        page: 0,
        sizeMM: 30,
        secureId: id,
      }),
    ).rejects.toThrow(/no pages/);
    },
    15_000,
  );

  it("splitSqlStatements terminates cleanly on arbitrary fuzzed SQL scripts", () => {
    const { seed, iterations } = getFuzzConfig(500);
    const rng = new SeededPRNG(seed);
    const tokens = [
      "SELECT 1",
      ";",
      "\n",
      "-- comment\n",
      "/* block */",
      "'plain'",
      "'trail\\'",
      "E'esc\\'quote'",
      '"ident"',
      "$$body; inside$$",
      "$fn$semi;colon$fn$",
      "a",
    ];

    for (let i = 0; i < iterations; i++) {
      const len = rng.int(1, 25);
      let sql = "";
      for (let j = 0; j < len; j++) {
        sql += rng.pick(tokens);
      }
      const stmts = splitSqlStatements(sql);
      expect(Array.isArray(stmts)).toBe(true);
      for (const st of stmts) {
        expect(st.length).toBeGreaterThan(0);
      }
    }
  });
});

describe("fuzzing: clone-risk state machine (10,000+ randomized transitions)", () => {
  it("preserves all mathematical & safety invariants across randomized scan streams", () => {
    const { seed, iterations } = getFuzzConfig(10_000);
    const rng = new SeededPRNG(seed);
    const sources = Array.from({ length: 12 }, (_, idx) =>
      `${idx.toString(16).padStart(2, "0")}${"f".repeat(62)}`,
    );

    const state = createCloneRiskState();
    let nowMs = 1_700_000_000_000;

    for (let i = 0; i < iterations; i++) {
      // Reset periodically to explore both fresh and long-running document histories
      if (i > 0 && i % 250 === 0) {
        state.scanCount = 0;
        state.uniqueSources.clear();
        state.score = 0;
        state.level = "low";
        state.lastScannedAtMs = null;
      }

      // Mix bursts (<30s), medium (<300s), hourly, multi-day decay, and clock skew (-5s)
      const bucket = rng.int(0, 5);
      let deltaMs: number;
      if (bucket === 0) deltaMs = rng.int(-5_000, 5_000);
      else if (bucket === 1) deltaMs = rng.int(0, 30_000);
      else if (bucket === 2) deltaMs = rng.int(30_000, 300_000);
      else if (bucket === 3) deltaMs = rng.int(300_000, 3_600_000);
      else if (bucket === 4) deltaMs = rng.int(3_600_000, 86_400_000 * 3);
      else deltaMs = 0;

      nowMs += deltaMs;
      const src = rng.pick(sources);
      const prevCount = state.scanCount;
      const out = stepRecordQrScan(state, src, nowMs);

      // Invariant assertions on EVERY single transition
      expect(out.scan_count, `seed=${seed} iter=${i}`).toBe(prevCount + 1);
      expect(out.unique_source_count).toBeGreaterThanOrEqual(1);
      expect(out.unique_source_count).toBeLessThanOrEqual(out.scan_count);
      expect(Number.isInteger(out.clone_risk_score)).toBe(true);
      expect(out.clone_risk_score).toBeGreaterThanOrEqual(0);
      expect(out.clone_risk_score).toBeLessThanOrEqual(100);

      // Exact ScoreLevelBijection invariant
      const expectedLevel =
        out.clone_risk_score >= 70
          ? "high"
          : out.clone_risk_score >= 35
            ? "medium"
            : "low";
      expect(out.clone_risk_level, `seed=${seed} iter=${i} score=${out.clone_risk_score}`).toBe(
        expectedLevel,
      );
      expect(out.cloning_suspected).toBe(out.clone_risk_level !== "low");
    }
  });
});

describe("fuzzing: auth password verifier and credential validators", () => {
  it("verifyPassword never throws and never returns true on arbitrary fuzzed hashes/inputs", async () => {
    const { seed, iterations } = getFuzzConfig(200);
    const rng = new SeededPRNG(seed);

    for (let i = 0; i < iterations; i++) {
      const pw = rng.asciiString(0, 160);
      const hash = rng.asciiString(0, 220);
      expect(await verifyPassword(pw, hash)).toBe(false);
      expect(typeof validateAuthEmail(pw) === "string" || validateAuthEmail(pw) === null).toBe(true);
      expect(typeof validateAuthPassword(pw) === "string" || validateAuthPassword(pw) === null).toBe(true);
    }
  });
});
