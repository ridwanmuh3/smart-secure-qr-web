import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { formatDateShort, formatDateLong, formatSize } from "../../shared/utils/format.js";

const queryMock = vi.fn();
const transactionMock = vi.fn();

vi.mock("@neondatabase/serverless", () => ({
  neon: vi.fn(() => {
    const fn: any = () => {};
    fn.query = queryMock;
    fn.transaction = transactionMock;
    return fn;
  }),
}));

const { getDatabase, resetDatabase } = await import("../../server/utils/db.js");

describe("conformance: NeonDatabase SQL adapter & parameterization", () => {
  const originalUrl = process.env.DATABASE_URL;

  beforeEach(() => {
    resetDatabase();
    queryMock.mockReset();
    transactionMock.mockReset();
    process.env.DATABASE_URL = "postgres://user:pass@ep-test.neon.tech/neondb?sslmode=require";
  });

  afterEach(() => {
    resetDatabase();
    if (originalUrl === undefined) delete process.env.DATABASE_URL;
    else process.env.DATABASE_URL = originalUrl;
  });

  it("uses strictly parameterized queries for all key and payload operations", async () => {
    const db = getDatabase();

    // findActiveSigningKey
    queryMock.mockResolvedValueOnce([{ public_key: "pk", private_key: "sk", fingerprint: "fp" }]);
    expect(await db.findActiveSigningKey("k1", "owner")).toEqual({
      public_key: "pk",
      private_key: "sk",
      fingerprint: "fp",
    });
    expect(queryMock.mock.calls[0]![0]).toContain("WHERE id = $1 AND owner_id = $2 AND revoked_at IS NULL");

    // insertQrPayload
    queryMock.mockResolvedValueOnce([]);
    await db.insertQrPayload({
      secure_id: "s1",
      document_hash: "h",
      file_name: "a.pdf",
      file_size: 10,
      encrypted_payload: "ct",
      outer_signature: "sig",
      timestamp: 123,
      key_pair_id: "k1",
      public_key: "pk",
      public_key_fingerprint: "fp",
      owner_id: "owner",
      metadata: "",
      signer_name: "",
      signer_role: "",
      organization_name: "",
      signer_email: "",
      valid_from: "2026-01-01T00:00:00.000Z",
      valid_until: "2026-01-02T00:00:00.000Z",
    });
    expect(queryMock.mock.calls[1]![1]).toHaveLength(18);

    // listKeyPairs (normalizes Date instances to ISO strings)
    const createdDate = new Date("2026-01-01T00:00:00.000Z");
    queryMock.mockResolvedValueOnce([
      {
        id: "k1",
        name: "Key 1",
        fingerprint: "fp",
        is_default: true,
        private_key: "sk",
        created_at: createdDate,
        revoked_at: null,
      },
    ]);
    const list = await db.listKeyPairs("owner");
    expect(list[0]!.created_at).toBe(createdDate.toISOString());
    expect(list[0]!.revoked_at).toBeNull();

    // createKeyWithRotation executes rotation + insert inside a single transaction
    transactionMock.mockImplementationOnce(async (cb: any) => {
      const txn = { query: vi.fn((sql: string, params: any[]) => ({ sql, params })) };
      const stmts = cb(txn);
      expect(stmts).toHaveLength(2);
      expect(stmts[0].sql).toContain("SET revoked_at = $2, is_default = FALSE, revoked_reason = 'rotated'");
      expect(stmts[1].sql).toContain("INSERT INTO key_pairs");
      return [[], [{ id: "k2", name: "Key 2", fingerprint: "fp2", is_default: true, created_at: createdDate }]];
    });
    const created = await db.createKeyWithRotation({
      name: "Key 2",
      public_key: "pk2",
      private_key: "sk2",
      fingerprint: "fp2",
      owner_id: "owner",
      rotated_at: createdDate.toISOString(),
    });
    expect(created.id).toBe("k2");

    // findKeyForRemove, deleteRevokedKey, revokeKey
    queryMock.mockResolvedValueOnce([{ id: "k1", revoked_at: createdDate }]);
    expect(await db.findKeyForRemove("k1", "owner")).toEqual({
      id: "k1",
      revoked_at: createdDate.toISOString(),
    });
    queryMock.mockResolvedValueOnce([{ id: "k1" }]);
    expect(await db.deleteRevokedKey("k1", "owner")).toEqual({ id: "k1" });
    queryMock.mockResolvedValueOnce([{ id: "k2" }]);
    expect(await db.revokeKey("k2", "owner", createdDate.toISOString())).toEqual({ id: "k2" });
  });

  it("setDefaultKey returns false without clearing defaults when target key is missing/revoked", async () => {
    const db = getDatabase();
    queryMock.mockResolvedValueOnce([]); // active check returns empty
    expect(await db.setDefaultKey("missing", "owner")).toBe(false);
    expect(transactionMock).not.toHaveBeenCalled();

    // When active key exists, runs transactional clear + set
    queryMock.mockResolvedValueOnce([{ "?column?": 1 }]);
    transactionMock.mockImplementationOnce(async (cb: any) => {
      const txn = { query: vi.fn((sql: string, params: any[]) => ({ sql, params })) };
      const stmts = cb(txn);
      expect(stmts).toHaveLength(2);
      return [[], [{ id: "k1" }]];
    });
    expect(await db.setDefaultKey("k1", "owner")).toBe(true);
  });

  it("covers export, token, payload lookup, scan risk, and scan log queries", async () => {
    const db = getDatabase();

    queryMock.mockResolvedValueOnce([{ public_key: "pk", name: "n" }]);
    expect(await db.findPublicKeyForExport("k1", "o")).toEqual({ public_key: "pk", name: "n" });

    queryMock.mockResolvedValueOnce([{ private_key: "sk", name: "n" }]);
    expect(await db.findPrivateKeyForExport("k1", "o")).toEqual({ private_key: "sk", name: "n" });

    queryMock.mockResolvedValueOnce([{ "?column?": 1 }]);
    expect(await db.qrPayloadExists("s1")).toBe(true);

    queryMock.mockResolvedValueOnce([]);
    await db.insertVerificationToken({
      secure_id: "s1",
      token_hash: "th",
      expires_at: "2026-01-01T00:01:00.000Z",
      source_fingerprint: "fp",
    });

    const dt = new Date("2026-01-01T00:00:00.000Z");
    queryMock.mockResolvedValueOnce([
      {
        secure_id: "s1",
        document_hash: "h",
        file_name: "a.pdf",
        file_size: "42",
        encrypted_payload: "ct",
        outer_signature: "sig",
        timestamp: "1700000000",
        key_pair_id: "k1",
        public_key: "pk",
        public_key_fingerprint: "abcd1234",
        metadata: null,
        signer_name: null,
        signer_role: null,
        organization_name: null,
        signer_email: null,
        valid_from: dt,
        valid_until: dt,
        created_at: dt,
      },
    ]);
    const payload = await db.findQrPayload("s1");
    expect(payload?.file_size).toBe(42);
    expect(payload?.timestamp).toBe(1700000000);
    expect(payload?.public_key_fingerprint).toBe("abcd1234");

    queryMock.mockResolvedValueOnce([{ public_key: "pk" }]);
    expect(await db.findPublicKeyByKeyPairId("k1")).toBe("pk");

    // Atomic single-use token consume SQL check
    queryMock.mockResolvedValueOnce([{ id: "tok1" }]);
    expect(await db.consumeVerificationToken("s1", "th", dt.toISOString())).toBe(true);
    const consumeSql = queryMock.mock.calls.at(-1)![0] as string;
    expect(consumeSql).toContain("consumed_at IS NULL");
    expect(consumeSql).toContain("expires_at > $3");

    queryMock.mockResolvedValueOnce([
      {
        scan_count: "2",
        unique_source_count: "2",
        clone_risk_score: "70",
        clone_risk_level: "high",
        cloning_suspected: true,
      },
    ]);
    expect(await db.recordQrScan("s1", "fp")).toEqual({
      scan_count: 2,
      unique_source_count: 2,
      clone_risk_score: 70,
      clone_risk_level: "high",
      cloning_suspected: true,
    });

    queryMock.mockResolvedValueOnce([{ "?column?": 1 }]);
    expect(await db.findOwnedQrPayload("s1", "o")).toBe(true);

    queryMock.mockResolvedValueOnce([
      { id: "7", secure_id: "s1", scanned_at: dt, source_ip: null, source_fingerprint: "fp" },
    ]);
    expect(await db.listScanLogs("s1")).toEqual([
      { id: 7, secure_id: "s1", scanned_at: dt.toISOString(), source_ip: "", source_fingerprint: "fp" },
    ]);
  });

  it("covers user and session queries with parameterized SQL", async () => {
    const db = getDatabase();
    const dt = new Date("2026-01-01T00:00:00.000Z");

    queryMock.mockResolvedValueOnce([
      { id: "u1", email: "a@b.c", name: "A", password_hash: "scrypt$...", is_demo: false, created_at: dt },
    ]);
    expect((await db.findUserByEmail("a@b.c"))?.id).toBe("u1");

    queryMock.mockResolvedValueOnce([
      { id: "u1", email: "a@b.c", name: "A", password_hash: "scrypt$...", is_demo: false, created_at: dt },
    ]);
    expect((await db.findUserById("u1"))?.email).toBe("a@b.c");

    queryMock.mockResolvedValueOnce([
      { id: "u2", email: "b@b.c", name: "B", is_demo: false, created_at: dt },
    ]);
    expect((await db.createUser({ email: "b@b.c", name: "B", password_hash: "h", is_demo: false })).id).toBe("u2");

    transactionMock.mockImplementationOnce(async (cb: any) => {
      const txn = { query: vi.fn((sql: string, params: any[]) => ({ sql, params })) };
      const stmts = cb(txn);
      expect(stmts).toHaveLength(2);
      expect(stmts[0].sql).toContain("DELETE FROM users");
      expect(stmts[1].sql).toContain("INSERT INTO users");
      return [[], [{ id: "11111111-1111-4111-8111-111111111111", email: "demo@smartqr.local", name: "Demo", is_demo: true, created_at: dt }]];
    });
    const demo = await db.upsertDemoUser({
      id: "11111111-1111-4111-8111-111111111111",
      email: "demo@smartqr.local",
      name: "Demo",
      password_hash: "h",
      is_demo: true,
    });
    expect(demo.is_demo).toBe(true);

    queryMock.mockResolvedValueOnce([]);
    await db.insertUserSession({ user_id: "u1", token_hash: "th", expires_at: dt.toISOString() });

    queryMock.mockResolvedValueOnce([
      { id: "u1", email: "a@b.c", name: "A", is_demo: false, created_at: dt },
    ]);
    expect((await db.findActiveSessionUser("th", dt.toISOString()))?.id).toBe("u1");
    expect(queryMock.mock.calls.at(-1)![0]).toContain("s.revoked_at IS NULL");

    queryMock.mockResolvedValueOnce([]);
    await db.revokeUserSession("th", dt.toISOString());
    expect(queryMock.mock.calls.at(-1)![0]).toContain("SET revoked_at = $2");
  });
});

describe("conformance: shared format utilities", () => {
  it("formats dates and byte sizes consistently", () => {
    expect(formatDateShort("2026-01-15T12:00:00.000Z")).toContain("2026");
    expect(formatDateLong(undefined)).toBe("-");
    expect(formatDateLong("2026-01-15T12:00:00.000Z")).toContain("2026");
    expect(formatSize(undefined)).toBe("-");
    expect(formatSize(0)).toBe("-");
    expect(formatSize(512)).toBe("512 B");
    expect(formatSize(2048)).toBe("2.0 KB");
    expect(formatSize(2 * 1024 * 1024)).toBe("2.00 MB");
  });
});
