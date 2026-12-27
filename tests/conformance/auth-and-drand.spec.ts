import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { randomUUID } from "node:crypto";
import { FakeDatabase } from "../fakes/database";
import {
  hashPassword,
  verifyPassword,
  validateAuthEmail,
  validateAuthPassword,
  validateAuthName,
  checkAuthRateLimit,
  resetAuthRateLimit,
  getDemoCredentials,
  DEMO_USER_ID,
} from "../../server/utils/auth.js";
import { SHARED_WORKSPACE_ID } from "../../server/utils/workspace.js";
import {
  registerUser,
  loginUser,
  loginDemoUser,
  resolveSessionUser,
  logoutSession,
} from "../../server/services/auth";
import {
  createKey,
  listKeys,
  removeKey,
  setDefaultKey,
  exportPublicKeyPEM,
  exportPrivateKeyPEM,
} from "../../server/services/keys";

// Mock tlock-js for Drand anti-spam conformance tests
const chainInfoMock = vi.fn();
const timelockEncryptMock = vi.fn();
const timelockDecryptMock = vi.fn();
const roundAtMock = vi.fn(() => 100);

vi.mock("tlock-js", () => ({
  HttpCachingChain: vi.fn(function (this: any, url: string) {
    this.url = url;
    this.info = () => chainInfoMock(url);
  }),
  HttpChainClient: vi.fn(function (this: any, chain: any) {
    this.chain = chain;
  }),
  roundAt: (...args: any[]) => roundAtMock(...args),
  timelockEncrypt: (...args: any[]) => timelockEncryptMock(...args),
  timelockDecrypt: (...args: any[]) => timelockDecryptMock(...args),
  Buffer: { from: (b: Buffer) => b },
}));

const { tlockEncrypt, tlockDecrypt, resetTlockState } = await import("../../server/utils/tlock.js");

describe("conformance: password hashing (scrypt) and auth validation", () => {
  it("hashes passwords with unique per-password salts and verifies in constant time", async () => {
    const h1 = await hashPassword("StrongPass!2026");
    const h2 = await hashPassword("StrongPass!2026");
    expect(h1).not.toBe(h2);
    expect(h1).toMatch(/^scrypt\$16384\$8\$1\$[0-9a-f]{32}\$[0-9a-f]{128}$/);
    expect(await verifyPassword("StrongPass!2026", h1)).toBe(true);
    expect(await verifyPassword("WrongPass!2026", h1)).toBe(false);
    expect(await verifyPassword("StrongPass!2026", "malformed-hash")).toBe(false);
    expect(await verifyPassword("", h1)).toBe(false);
  });

  it("enforces email, password, and name validation boundaries", () => {
    expect(validateAuthEmail("user@example.edu")).toBeNull();
    expect(validateAuthEmail("bad-email")).not.toBeNull();
    expect(validateAuthEmail("")).not.toBeNull();

    expect(validateAuthPassword("12345678")).toBeNull();
    expect(validateAuthPassword("short")).not.toBeNull();
    expect(validateAuthPassword("x".repeat(129))).not.toBeNull();

    expect(validateAuthName("Alice")).toBeNull();
    expect(validateAuthName("   ")).not.toBeNull();
    expect(validateAuthName("a".repeat(121))).not.toBeNull();
  });

  it("rate limits excessive auth attempts with HTTP 429", () => {
    resetAuthRateLimit();
    const now = 1_700_000_000_000;
    for (let i = 0; i < 20; i++) {
      expect(() => checkAuthRateLimit("login:198.51.100.0/24", now + i)).not.toThrow();
    }
    expect(() => checkAuthRateLimit("login:198.51.100.0/24", now + 25)).toThrow();
    resetAuthRateLimit();
  });
});

describe("conformance: auth session lifecycle, demo account, and tenant isolation", () => {
  it("supports one-click demo login with isolated dedicated signing key (never leaks SHARED_WORKSPACE_ID/E2E keys)", async () => {
    const db = new FakeDatabase();
    const demoCreds = getDemoCredentials();

    // Seed a legacy/E2E key and legacy demo user row under SHARED_WORKSPACE_ID
    db.seed("users", [
      {
        id: SHARED_WORKSPACE_ID,
        email: demoCreds.email,
        name: "Old Demo",
        password_hash: "scrypt$16384$8$1$" + "0".repeat(32) + "$" + "0".repeat(128),
        is_demo: true,
        created_at: new Date().toISOString(),
      },
    ]);
    await createKey(db.asClient(), "e2e-test-key", SHARED_WORKSPACE_ID);

    expect(DEMO_USER_ID).not.toBe(SHARED_WORKSPACE_ID);

    const oneClick = await loginDemoUser(db.asClient());
    expect(oneClick.user.id).toBe(DEMO_USER_ID);
    expect(oneClick.user.is_demo).toBe(true);
    expect(oneClick.user.email).toBe(demoCreds.email);

    // Demo user gets its own dedicated signing key and NEVER sees the e2e-test-key
    const demoKeys = await listKeys(db.asClient(), DEMO_USER_ID);
    expect(demoKeys.data).toHaveLength(1);
    expect(demoKeys.data[0]!.name).toBe("Demo Signing Key (P-256)");
    expect(demoKeys.data[0]!.has_private_key).toBe(true);
    expect(demoKeys.data[0]!.is_default).toBe(true);

    const resolved = await resolveSessionUser(db.asClient(), oneClick.rawToken);
    expect(resolved?.id).toBe(DEMO_USER_ID);

    // Manual credential login works with the advertised demo email/password and does NOT duplicate the demo key
    const manual = await loginUser(db.asClient(), {
      email: demoCreds.email,
      password: demoCreds.password,
    });
    expect(manual.user.id).toBe(DEMO_USER_ID);
    expect((await listKeys(db.asClient(), DEMO_USER_ID)).data).toHaveLength(1);

    // Logout revokes session immediately
    await logoutSession(db.asClient(), oneClick.rawToken);
    expect(await resolveSessionUser(db.asClient(), oneClick.rawToken)).toBeNull();
    // Other session stays valid
    expect((await resolveSessionUser(db.asClient(), manual.rawToken))?.id).toBe(DEMO_USER_ID);
  });

  it("enforces registration uniqueness, reserved demo email, and credential checks", async () => {
    const db = new FakeDatabase();
    const demoCreds = getDemoCredentials();

    await expect(
      registerUser(db.asClient(), {
        name: "Impostor",
        email: demoCreds.email,
        password: "Password!2026",
      }),
    ).rejects.toMatchObject({ statusCode: 409 });

    const created = await registerUser(db.asClient(), {
      name: "Dr. Alice",
      email: "Alice@Example.edu",
      password: "Password!2026",
    });
    expect(created.user.email).toBe("alice@example.edu");
    expect(created.user.is_demo).toBe(false);

    // Duplicate email rejected
    await expect(
      registerUser(db.asClient(), {
        name: "Alice 2",
        email: "alice@example.edu",
        password: "Password!2026",
      }),
    ).rejects.toMatchObject({ statusCode: 409 });

    // Wrong password rejected with 401
    await expect(
      loginUser(db.asClient(), {
        email: "alice@example.edu",
        password: "WrongPassword!9",
      }),
    ).rejects.toMatchObject({ statusCode: 401 });
  });

  it("enforces strict tenant isolation across key management operations", async () => {
    const db = new FakeDatabase();
    const alice = await registerUser(db.asClient(), {
      name: "Alice",
      email: "alice@lab.test",
      password: "Password!2026",
    });
    const bob = await registerUser(db.asClient(), {
      name: "Bob",
      email: "bob@lab.test",
      password: "Password!2026",
    });

    const aliceKey = await createKey(db.asClient(), "alice-signing-key", alice.user.id);
    const bobKey = await createKey(db.asClient(), "bob-signing-key", bob.user.id);

    // Each user sees only their own keys
    const aliceList = await listKeys(db.asClient(), alice.user.id);
    const bobList = await listKeys(db.asClient(), bob.user.id);
    expect(aliceList.data.map((k) => k.id)).toEqual([aliceKey.data.id]);
    expect(bobList.data.map((k) => k.id)).toEqual([bobKey.data.id]);

    // Bob cannot export, revoke, delete, or setDefault on Alice's key
    await expect(exportPublicKeyPEM(db.asClient(), aliceKey.data.id, bob.user.id)).rejects.toMatchObject({
      statusCode: 404,
    });
    await expect(exportPrivateKeyPEM(db.asClient(), aliceKey.data.id, bob.user.id)).rejects.toMatchObject({
      statusCode: 404,
    });
    await expect(removeKey(db.asClient(), aliceKey.data.id, false, bob.user.id)).rejects.toMatchObject({
      statusCode: 404,
    });
    await expect(setDefaultKey(db.asClient(), aliceKey.data.id, bob.user.id)).rejects.toMatchObject({
      statusCode: 404,
    });

    // Alice's key remains untouched and active
    expect(db.rows("key_pairs").find((r) => r.id === aliceKey.data.id)?.revoked_at).toBeNull();
  });
});

describe("conformance: Drand anti-spam protection (dedup, cache, semaphore, failover)", () => {
  const prevConcurrency = process.env.NUXT_DRAND_MAX_CONCURRENCY;
  const prevUrls = process.env.NUXT_DRAND_URLS;

  beforeEach(() => {
    resetTlockState();
    chainInfoMock.mockReset();
    timelockEncryptMock.mockReset();
    timelockDecryptMock.mockReset();
    roundAtMock.mockClear();
    delete process.env.NUXT_DRAND_MAX_CONCURRENCY;
    delete process.env.NUXT_DRAND_URLS;
  });

  afterEach(() => {
    resetTlockState();
    if (prevConcurrency === undefined) delete process.env.NUXT_DRAND_MAX_CONCURRENCY;
    else process.env.NUXT_DRAND_MAX_CONCURRENCY = prevConcurrency;
    if (prevUrls === undefined) delete process.env.NUXT_DRAND_URLS;
    else process.env.NUXT_DRAND_URLS = prevUrls;
  });

  it("coalesces 20 concurrent tlockDecrypt calls for the same ciphertext into 1 upstream Drand request", async () => {
    timelockDecryptMock.mockImplementation(async () => {
      await new Promise((r) => setTimeout(r, 20));
      return Buffer.from("decrypted-payload");
    });

    const results = await Promise.all(
      Array.from({ length: 20 }, () => tlockDecrypt("same-armor-ciphertext")),
    );

    expect(timelockDecryptMock).toHaveBeenCalledTimes(1);
    for (const buf of results) {
      expect(buf.toString()).toBe("decrypted-payload");
    }

    // Subsequent sequential call hits short-lived immutable beacon cache (still 1 total call)
    const cached = await tlockDecrypt("same-armor-ciphertext");
    expect(cached.toString()).toBe("decrypted-payload");
    expect(timelockDecryptMock).toHaveBeenCalledTimes(1);
  });

  it("coalesces concurrent chain.info() lookups across parallel tlockEncrypt calls", async () => {
    chainInfoMock.mockImplementation(async () => {
      await new Promise((r) => setTimeout(r, 15));
      return { genesis_time: 0, period: 3 };
    });
    timelockEncryptMock.mockResolvedValue("ct");

    await Promise.all(
      Array.from({ length: 12 }, (_, i) => tlockEncrypt(Buffer.from(`doc-${i}`), new Date())),
    );

    expect(chainInfoMock).toHaveBeenCalledTimes(1);
    expect(timelockEncryptMock).toHaveBeenCalledTimes(12);
  });

  it("enforces bounded concurrency semaphore so burst distinct decrypts do not flood Drand", async () => {
    process.env.NUXT_DRAND_MAX_CONCURRENCY = "2";
    resetTlockState();

    let inFlight = 0;
    let maxObserved = 0;
    timelockDecryptMock.mockImplementation(async (ct: string) => {
      inFlight++;
      maxObserved = Math.max(maxObserved, inFlight);
      await new Promise((r) => setTimeout(r, 15));
      inFlight--;
      return Buffer.from(`ok:${ct}`);
    });

    await Promise.all(
      Array.from({ length: 10 }, () => tlockDecrypt(`distinct-${randomUUID()}`)),
    );

    expect(maxObserved).toBeLessThanOrEqual(2);
    expect(timelockDecryptMock).toHaveBeenCalledTimes(10);
  });

  it("fails over to secondary official Drand endpoint on 429 rate-limit, but does NOT retry 'too early' errors", async () => {
    process.env.NUXT_DRAND_URLS = "https://ep1.example,https://ep2.example";
    resetTlockState();

    // Case 1: HTTP 429 on ep1 -> fails over cleanly to ep2
    timelockDecryptMock
      .mockRejectedValueOnce(new Error("HTTP 429 Too Many Requests"))
      .mockResolvedValueOnce(Buffer.from("recovered-from-ep2"));

    const recovered = await tlockDecrypt("ct-rate-limited");
    expect(recovered.toString()).toBe("recovered-from-ep2");
    expect(timelockDecryptMock).toHaveBeenCalledTimes(2);

    // Case 2: round not yet published -> fails fast without spamming other endpoints
    timelockDecryptMock.mockReset();
    timelockDecryptMock.mockRejectedValueOnce(new Error("too early to decrypt round"));
    await expect(tlockDecrypt("ct-future-round")).rejects.toThrow(/too early/);
    expect(timelockDecryptMock).toHaveBeenCalledTimes(1);
  });
});
