import { describe, it, expect } from "vitest";
import { randomUUID } from "node:crypto";
import { FakeSupabaseDB } from "../fakes/supabase";
import { issueScanToken } from "../../server/services/scan-token";

describe("scan-token service", () => {
  it("returns found:false for a secure_id with no matching payload", async () => {
    const db = new FakeSupabaseDB();
    const result = await issueScanToken(db.asClient(), randomUUID(), "203.0.113.1");
    expect(result.found).toBe(false);
    expect(result.rawToken).toBeUndefined();
  });

  it("issues a raw token and stores its hash + fingerprint, not the raw value", async () => {
    const secureId = randomUUID();
    const db = new FakeSupabaseDB();
    db.seed("qr_payloads", [{ secure_id: secureId }]);

    const result = await issueScanToken(db.asClient(), secureId, "203.0.113.1");
    expect(result.found).toBe(true);
    expect(result.rawToken).toMatch(/^[A-Za-z0-9_-]{20,}$/);

    const stored = db.rows("verification_tokens")[0]!;
    expect(stored.secure_id).toBe(secureId);
    expect(stored.token_hash).not.toBe(result.rawToken);
    expect(stored.source_ip).toBe("");
    expect(typeof stored.source_fingerprint).toBe("string");
  });

  it("respects NUXT_VERIFY_TOKEN_TTL_SEC with a 10s floor", async () => {
    const prev = process.env.NUXT_VERIFY_TOKEN_TTL_SEC;
    process.env.NUXT_VERIFY_TOKEN_TTL_SEC = "1";
    try {
      const secureId = randomUUID();
      const db = new FakeSupabaseDB();
      db.seed("qr_payloads", [{ secure_id: secureId }]);

      const before = Date.now();
      await issueScanToken(db.asClient(), secureId, "203.0.113.1");
      const stored = db.rows("verification_tokens")[0]!;
      const ttlMs = new Date(stored.expires_at).getTime() - before;

      expect(ttlMs).toBeGreaterThanOrEqual(10_000 - 50);
      expect(ttlMs).toBeLessThan(11_000);
    } finally {
      if (prev === undefined) delete process.env.NUXT_VERIFY_TOKEN_TTL_SEC;
      else process.env.NUXT_VERIFY_TOKEN_TTL_SEC = prev;
    }
  });

  it("throws a 500 when the token insert fails", async () => {
    const secureId = randomUUID();
    const db = new FakeSupabaseDB();
    db.seed("qr_payloads", [{ secure_id: secureId }]);
    db.forceNextError("verification_tokens", "insert");

    await expect(issueScanToken(db.asClient(), secureId, "203.0.113.1")).rejects.toMatchObject({
      statusCode: 500,
    });
  });
});
