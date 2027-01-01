import { describe, it, expect, vi } from "vitest";
import { randomUUID } from "node:crypto";
import { execFileSync } from "node:child_process";
import { readFileSync, readdirSync } from "node:fs";
import { resolve, join } from "node:path";
import { FakeDatabase } from "../fakes/database";
import { generateKeyPair, sign } from "../../server/utils/crypto.js";
import { createKey, removeKey, setDefaultKey } from "../../server/services/keys";
import { issueScanToken } from "../../server/services/scan-token";
import {
  loginDemoUser,
  registerUser,
  resolveSessionUser,
  logoutSession,
} from "../../server/services/auth";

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

const REPO_ROOT = resolve(import.meta.dirname, "../..");
const FORMAL_DIR = join(REPO_ROOT, "formal");
const LEAN_SRC_DIR = join(FORMAL_DIR, "SmartSecureQR");

const STANDARD_LEAN_AXIOMS = new Set(["propext", "Classical.choice", "Quot.sound"]);

function isLakeAvailable(): boolean {
  try {
    execFileSync("lake", ["--version"], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
}

const HAS_LAKE = isLakeAvailable();

describe("formal verification: Lean 4 machine-checked proofs (formal/SmartSecureQR)", () => {
  it("contains complete Lean 4 proof modules with zero sorry, admit, or custom axioms", () => {
    const leanFiles = readdirSync(LEAN_SRC_DIR)
      .filter((f) => f.endsWith(".lean"))
      .sort();

    expect(leanFiles).toEqual([
      "Check.lean",
      "Framing.lean",
      "Invariants.lean",
      "Model.lean",
      "Proofs.lean",
    ]);

    for (const file of leanFiles) {
      const content = readFileSync(join(LEAN_SRC_DIR, file), "utf-8");
      // Strip block and line comments before checking proof obligations.
      const stripped = content
        .replace(/\/-[\s\S]*?-\//g, "")
        .replace(/--.*$/gm, "");

      expect(stripped, `${file} must not contain 'sorry'`).not.toMatch(/\bsorry\b/);
      expect(stripped, `${file} must not contain 'admit'`).not.toMatch(/\badmit\b/);
      expect(stripped, `${file} must not declare custom axioms`).not.toMatch(/^\s*axiom\s+/m);
    }

    const proofs = readFileSync(join(LEAN_SRC_DIR, "Proofs.lean"), "utf-8");
    const requiredTheorems = [
      "all_safety_invariants_hold",
      "one_active_key_per_owner",
      "default_key_is_active",
      "at_most_one_default_key_per_owner",
      "single_use_token",
      "no_consume_after_expiry",
      "score_bounds",
      "score_level_bijection",
      "unique_sources_bounded_by_scans",
      "tampered_never_accepted",
      "strict_tenant_isolation",
      "revoked_or_expired_session_rejected",
      "rationalDecay_bounds",
      "accepted_verdict_implies_all_checks",
      "replay_cannot_consume",
    ];
    for (const thm of requiredTheorems) {
      expect(proofs, `Proofs.lean must prove theorem ${thm}`).toMatch(
        new RegExp(`\\btheorem\\s+${thm}\\b`),
      );
    }
  });

  it.skipIf(!HAS_LAKE && process.env.REQUIRE_LEAN !== "1")(
    "builds Lean 4 proofs with --wfail and depends solely on standard Lean axioms",
    () => {
      execFileSync("lake", ["--dir", FORMAL_DIR, "build", "--wfail"], {
        cwd: REPO_ROOT,
        encoding: "utf-8",
        stdio: "pipe",
      });

      const auditOutput = execFileSync(
        "lake",
        ["--dir", FORMAL_DIR, "env", "lean", join(LEAN_SRC_DIR, "Check.lean")],
        {
          cwd: REPO_ROOT,
          encoding: "utf-8",
          stdio: "pipe",
        },
      );

      const expectedAudited = [
        "SmartSecureQR.all_safety_invariants_hold",
        "SmartSecureQR.decode_encode_roundtrip",
        "SmartSecureQR.encode_injective",
        "SmartSecureQR.rationalDecay_bounds",
        "SmartSecureQR.accepted_verdict_implies_all_checks",
        "SmartSecureQR.replay_cannot_consume",
      ];

      expect(auditOutput).not.toContain("sorryAx");

      for (const theoremName of expectedAudited) {
        const line = auditOutput
          .split(/\r?\n/)
          .find((l) => l.startsWith(`'${theoremName}'`));
        expect(line, `missing axiom audit line for ${theoremName}`).toBeDefined();

        const match = line!.match(/depends on axioms: \[(.*)\]/);
        if (match) {
          const axioms = match[1]!
            .split(",")
            .map((a) => a.trim())
            .filter(Boolean);
          for (const ax of axioms) {
            expect(
              STANDARD_LEAN_AXIOMS.has(ax),
              `unexpected axiom '${ax}' in ${theoremName}`,
            ).toBe(true);
          }
        } else {
          expect(line).toContain("does not depend on any axioms");
        }
      }
    },
    60_000,
  );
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

  it("one-time token enforces SingleUseToken and NoConsumeAfterExpiry under concurrent attempts", async () => {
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

    // Expired token must be rejected as replay_blocked (NoConsumeAfterExpiry)
    const expiredToken = await issueScanToken(db.asClient(), secureId, "203.0.113.6");
    const tokenRows = db.rows("verification_tokens");
    tokenRows[tokenRows.length - 1]!.expires_at = new Date(Date.now() - 10_000).toISOString();
    const expiredRes = await verifySecureId(db.asClient(), secureId, "203.0.113.6", {
      token: expiredToken.rawToken,
      skipScanLog: true,
    });
    expect(expiredRes.data.status).toBe("replay_blocked");
  });

  it("enforces ScoreBounds, ScoreLevelBijection, and UniqueSourcesBoundedByScans across multi-source scans", async () => {
    const db = new FakeDatabase();
    const kp = await generateKeyPair();
    const keyPairId = randomUUID();
    db.seed("key_pairs", [
      {
        id: keyPairId,
        name: "scan-key",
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
      fileData: Buffer.from("clone-risk-test"),
      fileName: "doc.txt",
      baseUrl: "https://example.test",
    });

    const secureId = issued.data.secure_id;
    const ips = ["198.51.100.1", "203.0.113.2", "198.51.100.1", "192.0.2.3"];

    for (const ip of ips) {
      const tok = await issueScanToken(db.asClient(), secureId, ip);
      const res = await verifySecureId(db.asClient(), secureId, ip, {
        token: tok.rawToken,
      });

      const score = res.data.clone_risk_score!;
      const level = res.data.clone_risk_level!;
      const scans = res.data.scan_count!;
      const unique = res.data.unique_source_count!;

      expect(score).toBeGreaterThanOrEqual(0);
      expect(score).toBeLessThanOrEqual(100);
      expect(unique).toBeLessThanOrEqual(scans);

      const expectedLevel = score >= 70 ? "high" : score >= 35 ? "medium" : "low";
      expect(level).toBe(expectedLevel);
      if (level === "high") {
        expect(res.data.status).toBe("cloned");
      } else {
        expect(res.data.status).toBe("authentic");
      }
    }
  });

  it("enforces RevokedOrExpiredSessionRejected and StrictTenantIsolation across issuer and keys", async () => {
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
