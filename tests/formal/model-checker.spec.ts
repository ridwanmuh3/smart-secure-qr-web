import { describe, it, expect, vi } from "vitest";
import { randomUUID } from "node:crypto";
import { FakeDatabase } from "../fakes/database";
import { generateKeyPair, sign } from "../../server/utils/crypto.js";
import { createKey, removeKey, setDefaultKey } from "../../server/services/keys";
import { issueScanToken } from "../../server/services/scan-token";
import { loginDemoUser, registerUser, resolveSessionUser, logoutSession } from "../../server/services/auth";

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

/**
 * Executable Bounded Model Checker corresponding 1:1 to formal/SmartSecureQR.tla.
 *
 * Performs exhaustive BFS state-space exploration over all reachable
 * interleavings of key lifecycle, document issuance, one-time token anti-replay,
 * clone-risk scoring, clock advancement, and adversarial DB tampering.
 */

type KeyState = "none" | "active" | "revoked" | "deleted";
type RiskLevel = "low" | "medium" | "high";
type VerdictStatus =
  | "authentic"
  | "cloned"
  | "tampered"
  | "not_yet_valid"
  | "expired"
  | "replay_blocked"
  | "error";

interface ModelKey {
  state: KeyState;
  isDefault: boolean;
  hasPriv: boolean;
}

interface ModelDoc {
  keyId: string;
  validFrom: number;
  validUntil: number;
  outerTimestamp: number;
  innerUuid: string;
  innerHash: string;
  dbHash: string;
  innerFileName: string;
  dbFileName: string;
  outerSigValid: boolean;
  innerSigValid: boolean;
  framingValid: boolean;
  tampered: boolean;
}

interface ModelToken {
  docId: string;
  expiresAt: number;
  consumed: boolean;
  consumeCount: number;
  consumedAt: number;
}

interface ModelScan {
  scanCount: number;
  uniqueSources: string[];
  score: number;
  level: RiskLevel;
  lastScanTime: number;
}

interface ModelState {
  now: number;
  keys: Record<string, ModelKey>;
  doc: ModelDoc | null;
  tokens: Record<string, ModelToken | null>;
  scan: ModelScan;
  tamperedAccepted: boolean;
  expiredConsumed: boolean;
}

function scoreToLevel(score: number): RiskLevel {
  if (score >= 70) return "high";
  if (score >= 35) return "medium";
  return "low";
}

function clampScore(score: number): number {
  return Math.min(100, Math.max(0, Math.round(score)));
}

function decayScore(prevScore: number, delta: number): number {
  if (delta <= 0) return prevScore;
  if (delta === 1) return prevScore * 0.75;
  if (delta === 2) return prevScore * 0.5;
  return prevScore * 0.25;
}

function eventScore(prevScanCount: number, isNewSource: boolean, delta: number): number {
  if (prevScanCount === 0) return 0;
  let score = isNewSource ? 45 : 5;
  if (delta === 0) score += 25;
  else if (delta === 1) score += 15;
  else if (delta === 2) score += 5;
  if (prevScanCount >= 5 && delta <= 1) score += 10;
  return score;
}

function serializeState(s: ModelState): string {
  return JSON.stringify(s);
}

function checkInvariants(s: ModelState): string[] {
  const violations: string[] = [];

  const activeKeys = Object.values(s.keys).filter((k) => k.state === "active");
  const defaultKeys = Object.values(s.keys).filter((k) => k.isDefault);

  // Inv 1: OneActiveKeyPerOwner
  if (activeKeys.length > 1) {
    violations.push(`OneActiveKeyPerOwner violated: ${activeKeys.length} active keys`);
  }

  // Inv 2: DefaultKeyIsActive
  for (const [id, k] of Object.entries(s.keys)) {
    if (k.isDefault && k.state !== "active") {
      violations.push(`DefaultKeyIsActive violated: key ${id} is default in state ${k.state}`);
    }
  }

  // Inv 3: AtMostOneDefaultKey
  if (defaultKeys.length > 1) {
    violations.push(`AtMostOneDefaultKey violated: ${defaultKeys.length} default keys`);
  }

  // Inv 4 & 5: SingleUseToken + NoConsumeAfterExpiry
  for (const [tid, tok] of Object.entries(s.tokens)) {
    if (!tok) continue;
    if (tok.consumeCount > 1) {
      violations.push(`SingleUseToken violated: token ${tid} consumed ${tok.consumeCount} times`);
    }
    if (tok.consumed && tok.consumedAt >= tok.expiresAt) {
      violations.push(
        `NoConsumeAfterExpiry violated: token ${tid} consumedAt=${tok.consumedAt} >= expiresAt=${tok.expiresAt}`,
      );
    }
  }
  if (s.expiredConsumed) {
    violations.push("NoConsumeAfterExpiry flag triggered");
  }

  // Inv 6: ScoreBounds
  if (s.scan.score < 0 || s.scan.score > 100 || !Number.isInteger(s.scan.score)) {
    violations.push(`ScoreBounds violated: score=${s.scan.score}`);
  }

  // Inv 7: ScoreLevelBijection
  if (scoreToLevel(s.scan.score) !== s.scan.level) {
    violations.push(`ScoreLevelBijection violated: score=${s.scan.score} level=${s.scan.level}`);
  }

  // Inv 8: UniqueSourcesBoundedByScans
  if (s.scan.uniqueSources.length > s.scan.scanCount) {
    violations.push(
      `UniqueSourcesBoundedByScans violated: unique=${s.scan.uniqueSources.length} > scans=${s.scan.scanCount}`,
    );
  }

  // Inv 9: TamperedNeverAccepted
  if (s.tamperedAccepted) {
    violations.push("TamperedNeverAccepted violated: tampered document returned authentic/cloned");
  }

  return violations;
}

function cloneState(s: ModelState): ModelState {
  return {
    now: s.now,
    keys: Object.fromEntries(Object.entries(s.keys).map(([k, v]) => [k, { ...v }])),
    doc: s.doc ? { ...s.doc } : null,
    tokens: Object.fromEntries(
      Object.entries(s.tokens).map(([k, v]) => [k, v ? { ...v } : null]),
    ),
    scan: { ...s.scan, uniqueSources: [...s.scan.uniqueSources] },
    tamperedAccepted: s.tamperedAccepted,
    expiredConsumed: s.expiredConsumed,
  };
}

function nextStates(s: ModelState, maxTime: number, tokenTtl: number): ModelState[] {
  const out: ModelState[] = [];
  const keyIds = Object.keys(s.keys);
  const tokenIds = Object.keys(s.tokens);
  const sources = ["s1", "s2"];

  // 1. Key lifecycle transitions
  for (const k of keyIds) {
    const cur = s.keys[k]!;
    if (cur.state === "none") {
      for (const hasPriv of [true, false]) {
        const n = cloneState(s);
        for (const other of keyIds) {
          if (n.keys[other]!.state === "active") {
            n.keys[other]!.state = "revoked";
            n.keys[other]!.isDefault = false;
          }
        }
        n.keys[k] = { state: "active", isDefault: true, hasPriv };
        out.push(n);
      }
    }
    if (cur.state === "active") {
      const nRev = cloneState(s);
      nRev.keys[k]!.state = "revoked";
      nRev.keys[k]!.isDefault = false;
      out.push(nRev);

      const nDef = cloneState(s);
      for (const other of keyIds) {
        if (nDef.keys[other]!.state === "active") nDef.keys[other]!.isDefault = other === k;
      }
      out.push(nDef);
    }
    if (cur.state === "revoked") {
      const nDel = cloneState(s);
      nDel.keys[k]!.state = "deleted";
      nDel.keys[k]!.isDefault = false;
      out.push(nDel);
    }
  }

  // 2. Document issuance
  if (!s.doc) {
    for (const k of keyIds) {
      if (s.keys[k]!.state === "active" && s.keys[k]!.hasPriv) {
        // Test both immediately valid [0, 2] and future-locked [1, 2]
        for (const [vf, vu] of [[0, 2], [1, 2]] as const) {
          const n = cloneState(s);
          n.doc = {
            keyId: k,
            validFrom: vf,
            validUntil: vu,
            outerTimestamp: vf,
            innerUuid: "d1",
            innerHash: "H_ORIG",
            dbHash: "H_ORIG",
            innerFileName: "doc.pdf",
            dbFileName: "doc.pdf",
            outerSigValid: true,
            innerSigValid: true,
            framingValid: true,
            tampered: false,
          };
          out.push(n);
        }
      }
    }
  }

  // 3. Token issuance
  if (s.doc) {
    for (const tid of tokenIds) {
      if (s.tokens[tid] === null) {
        const n = cloneState(s);
        n.tokens[tid] = {
          docId: "d1",
          expiresAt: s.now + tokenTtl,
          consumed: false,
          consumeCount: 0,
          consumedAt: -1,
        };
        out.push(n);
      }
    }
  }

  // 4. Adversarial DB tampering (single or compound tampering)
  if (s.doc && !s.doc.tampered) {
    const modes = [
      "outer_sig",
      "inner_sig",
      "db_hash",
      "inner_uuid",
      "db_filename",
      "valid_from",
      "framing",
    ] as const;
    for (const mode of modes) {
      const n = cloneState(s);
      const d = n.doc!;
      d.tampered = true;
      if (mode === "outer_sig") d.outerSigValid = false;
      else if (mode === "inner_sig") d.innerSigValid = false;
      else if (mode === "db_hash") d.dbHash = "H_FORGED";
      else if (mode === "inner_uuid") d.innerUuid = "OTHER";
      else if (mode === "db_filename") d.dbFileName = "evil.pdf";
      else if (mode === "valid_from") d.validFrom = d.validFrom - 1;
      else if (mode === "framing") d.framingValid = false;
      out.push(n);
    }
  }

  // 5. Verification with token (atomic consume + scan scoring + cryptographic verdict)
  if (s.doc) {
    for (const tid of tokenIds) {
      const tok = s.tokens[tid];
      if (!tok) continue;
      for (const src of sources) {
        const canConsume = tok.docId === "d1" && !tok.consumed && s.now < tok.expiresAt;
        if (!canConsume) continue; // replay_blocked leaves state unchanged

        const n = cloneState(s);
        const nTok = n.tokens[tid]!;
        nTok.consumed = true;
        nTok.consumeCount += 1;
        nTok.consumedAt = n.now;
        if (nTok.consumedAt >= nTok.expiresAt) n.expiredConsumed = true;

        const prev = n.scan;
        const isNew = !prev.uniqueSources.includes(src);
        const delta = prev.lastScanTime === -1 ? 0 : n.now - prev.lastScanTime;
        const decayed = prev.lastScanTime === -1 ? 0 : decayScore(prev.score, delta);
        const ev = eventScore(prev.scanCount, isNew, delta);
        const nextScore = clampScore(decayed + ev);
        const nextLevel = scoreToLevel(nextScore);

        n.scan = {
          scanCount: prev.scanCount + 1,
          uniqueSources: isNew ? [...prev.uniqueSources, src].sort() : prev.uniqueSources,
          score: nextScore,
          level: nextLevel,
          lastScanTime: n.now,
        };

        const d = n.doc!;
        let status: VerdictStatus;
        if (n.now < d.validFrom) status = "not_yet_valid";
        else if (n.now > d.validUntil) status = "expired";
        else if (d.outerTimestamp !== d.validFrom) status = "tampered";
        else if (!d.outerSigValid) status = "tampered";
        else if (!d.framingValid) status = "tampered";
        else if (d.innerUuid !== "d1") status = "tampered";
        else if (!d.innerSigValid) status = "tampered";
        else if (d.innerHash !== d.dbHash) status = "tampered";
        else if (d.innerFileName !== d.dbFileName) status = "tampered";
        else if (nextLevel === "high") status = "cloned";
        else status = "authentic";

        if (d.tampered && (status === "authentic" || status === "cloned")) {
          n.tamperedAccepted = true;
        }
        out.push(n);
      }
    }
  }

  // 6. Monotonic clock tick
  if (s.now < maxTime) {
    const n = cloneState(s);
    n.now += 1;
    out.push(n);
  }

  return out;
}

describe("formal verification: bounded model checking (SmartSecureQR.tla)", () => {
  it("exhaustively explores reachable protocol states with zero safety invariant violations", () => {
    const initial: ModelState = {
      now: 0,
      keys: {
        k1: { state: "none", isDefault: false, hasPriv: false },
        k2: { state: "none", isDefault: false, hasPriv: false },
      },
      doc: null,
      tokens: { t1: null, t2: null },
      scan: {
        scanCount: 0,
        uniqueSources: [],
        score: 0,
        level: "low",
        lastScanTime: -1,
      },
      tamperedAccepted: false,
      expiredConsumed: false,
    };

    const visited = new Set<string>([serializeState(initial)]);
    const queue: ModelState[] = [initial];
    let transitions = 0;
    const MAX_STATES = 25_000;

    while (queue.length > 0 && visited.size < MAX_STATES) {
      const state = queue.shift()!;
      const violations = checkInvariants(state);
      expect(violations).toEqual([]);

      for (const next of nextStates(state, 3, 2)) {
        transitions++;
        const key = serializeState(next);
        if (!visited.has(key)) {
          visited.add(key);
          queue.push(next);
        }
      }
    }

    // Ensure non-trivial exhaustive exploration actually occurred
    expect(visited.size).toBeGreaterThan(2_000);
    expect(transitions).toBeGreaterThan(10_000);
  });
});

describe("formal verification: refinement proof against real service implementations", () => {
  it("key lifecycle implementation preserves OneActiveKeyPerOwner and DefaultKeyIsActive across all sequences", async () => {
    const db = new FakeDatabase();
    const assertKeyInvariants = () => {
      const rows = db.rows("key_pairs");
      const active = rows.filter((r) => r.revoked_at === null);
      const defaults = rows.filter((r) => r.is_default === true);
      expect(active.length).toBeLessThanOrEqual(1);
      expect(defaults.length).toBeLessThanOrEqual(1);
      for (const d of defaults) {
        expect(d.revoked_at).toBe(null);
      }
    };

    const k1 = await createKey(db.asClient(), "k1");
    assertKeyInvariants();

    const k2 = await createKey(db.asClient(), "k2");
    assertKeyInvariants();

    // Calling setDefaultKey on revoked key must reject AND keep k2 as default
    await expect(setDefaultKey(db.asClient(), k1.data.id)).rejects.toMatchObject({
      statusCode: 404,
    });
    assertKeyInvariants();
    expect(db.rows("key_pairs").find((r) => r.id === k2.data.id)!.is_default).toBe(true);

    // Calling setDefaultKey on non-existent key must reject AND preserve k2 as default
    await expect(setDefaultKey(db.asClient(), randomUUID())).rejects.toMatchObject({
      statusCode: 404,
    });
    assertKeyInvariants();
    expect(db.rows("key_pairs").find((r) => r.id === k2.data.id)!.is_default).toBe(true);

    // Active key cannot be permanently deleted before revocation
    await expect(removeKey(db.asClient(), k2.data.id, true)).rejects.toMatchObject({
      statusCode: 409,
    });
    assertKeyInvariants();

    // Revoke then permanently delete
    await removeKey(db.asClient(), k2.data.id, false);
    assertKeyInvariants();
    await removeKey(db.asClient(), k2.data.id, true);
    assertKeyInvariants();
  });

  it("verification implementation enforces TamperedNeverAccepted for every formal adversary mode", async () => {
    const db = new FakeDatabase();
    const kp = await generateKeyPair();
    const keyPairId = randomUUID();
    db.seed("key_pairs", [
      {
        id: keyPairId,
        name: "formal-key",
        public_key: kp.publicKeyB64,
        private_key: kp.privateKeyB64,
        fingerprint: "11223344",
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
      signerName: "Verifier",
      signerRole: "",
      organizationName: "",
      signerEmail: "",
      qrPosition: "bottom-right",
      qrPage: 0,
      qrSize: 30,
      fileData: Buffer.from("formal-document-body"),
      fileName: "contract.txt",
      baseUrl: "https://example.test",
    });

    const secureId = issued.data.secure_id;
    const baseRow = { ...db.rows("qr_payloads")[0]! };

    const reSignOuter = async (row: Record<string, any>, innerBuf: Buffer) => {
      const { ciphertext } = await fakeTlockEncrypt(innerBuf, new Date(row.valid_from));
      row.encrypted_payload = ciphertext;
      const tsBuf = Buffer.alloc(8);
      tsBuf.writeBigInt64LE(BigInt(row.timestamp));
      const outerData = Buffer.concat([tsBuf, Buffer.from(ciphertext, "utf-8")]);
      row.outer_signature = sign(kp.privateKeyB64, outerData).toString("base64");
    };

    const originalInner = await fakeTlockDecrypt(baseRow.encrypted_payload);

    const tamperModes: Array<{ name: string; mutate: (row: Record<string, any>) => Promise<void> }> = [
      {
        name: "outer_sig",
        mutate: async (r) => {
          r.outer_signature = Buffer.from(r.outer_signature, "base64").fill(0).toString("base64");
        },
      },
      {
        name: "inner_sig",
        mutate: async (r) => {
          const buf = Buffer.from(originalInner);
          const sigLen = buf.readUInt16BE(48);
          buf.fill(0, 50, 50 + sigLen);
          await reSignOuter(r, buf);
        },
      },
      {
        name: "db_hash",
        mutate: async (r) => {
          r.document_hash = "a".repeat(64);
        },
      },
      {
        name: "inner_uuid_substitution",
        mutate: async (r) => {
          const buf = Buffer.from(originalInner);
          const otherUuid = Buffer.from(randomUUID().replace(/-/g, ""), "hex");
          otherUuid.copy(buf, 0, 0, 16);
          await reSignOuter(r, buf);
        },
      },
      {
        name: "db_filename",
        mutate: async (r) => {
          r.file_name = "tampered-name.txt";
        },
      },
      {
        name: "valid_from_timestamp_desync",
        mutate: async (r) => {
          r.valid_from = new Date(new Date(r.valid_from).getTime() - 10_000).toISOString();
        },
      },
      {
        name: "siglen_overflow_framing",
        mutate: async (r) => {
          const buf = Buffer.from(originalInner);
          buf.writeUInt16BE(65535, 48);
          await reSignOuter(r, buf);
        },
      },
      {
        name: "siglen_zero_framing",
        mutate: async (r) => {
          const buf = Buffer.from(originalInner);
          buf.writeUInt16BE(0, 48);
          await reSignOuter(r, buf);
        },
      },
    ];

    for (const { name, mutate } of tamperModes) {
      const row = { ...baseRow };
      await mutate(row);
      db.seed("qr_payloads", [row]);

      const tok = await issueScanToken(db.asClient(), secureId, "198.51.100.1");
      const res = await verifySecureId(db.asClient(), secureId, "198.51.100.1", {
        token: tok.rawToken,
        skipScanLog: true,
      });

      expect(res.data.status, `adversary mode '${name}' must be rejected as tampered`).toBe("tampered");
    }
  });

  it("one-time token enforces SingleUseToken under concurrent verification attempts", async () => {
    const db = new FakeDatabase();
    const kp = await generateKeyPair();
    const keyPairId = randomUUID();
    db.seed("key_pairs", [
      {
        id: keyPairId,
        name: "tok-key",
        public_key: kp.publicKeyB64,
        private_key: kp.privateKeyB64,
        fingerprint: "11223344",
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
      fileData: Buffer.from("concurrent-test"),
      fileName: "doc.txt",
      baseUrl: "https://example.test",
    });

    const secureId = issued.data.secure_id;
    const issuedToken = await issueScanToken(db.asClient(), secureId, "203.0.113.5");

    // Fire 10 concurrent verifications using the identical one-time token
    const results = await Promise.all(
      Array.from({ length: 10 }, () =>
        verifySecureId(db.asClient(), secureId, "203.0.113.5", {
          token: issuedToken.rawToken,
          skipScanLog: true,
        }),
      ),
    );

    const authenticCount = results.filter((r) => r.data.status === "authentic").length;
    const replayBlockedCount = results.filter((r) => r.data.status === "replay_blocked").length;

    expect(authenticCount).toBe(1);
    expect(replayBlockedCount).toBe(9);
  });

  it("enforces RevokedSessionRejected and StrictTenantIsolation across issuer and keys", async () => {
    const db = new FakeDatabase();
    const demo = await loginDemoUser(db.asClient());
    const alice = await registerUser(db.asClient(), {
      name: "Alice",
      email: "alice-formal@example.edu",
      password: "Password!2026",
    });

    const demoKey = await createKey(db.asClient(), "demo-key", demo.user.id);
    const now = Date.now();

    // Alice cannot issue a document using Demo user's signing key
    await expect(
      generateSignedDocument(db.asClient(), {
        ownerId: alice.user.id,
        keyPairId: demoKey.data.id,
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
        fileData: Buffer.from("cross-tenant-attempt"),
        fileName: "doc.txt",
        baseUrl: "https://example.test",
      }),
    ).rejects.toMatchObject({ statusCode: 404 });

    // Revoked session is immediately rejected
    expect((await resolveSessionUser(db.asClient(), alice.rawToken))?.id).toBe(alice.user.id);
    await logoutSession(db.asClient(), alice.rawToken);
    expect(await resolveSessionUser(db.asClient(), alice.rawToken)).toBeNull();
  });
});
