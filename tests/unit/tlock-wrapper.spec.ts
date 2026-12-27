import { describe, it, expect, vi } from "vitest";

// Test OUR wrapper logic (client singleton reuse, correct call wiring) without
// hitting the public Drand network. The real network roundtrip is covered
// separately (network-gated, TLOCK_ONLINE=1) in tests/unit/tlock.spec.ts.
const chainInfoMock = { genesis_time: 0, period: 3 };
const HttpCachingChainMock = vi.fn(function (this: any, url: string) {
  this.url = url;
  this.info = vi.fn(async () => chainInfoMock);
});
const HttpChainClientMock = vi.fn(function (this: any, chain: any) {
  this.chain = chain;
});
const roundAtMock = vi.fn((_ms: number, _info: any) => 42);
const timelockEncryptMock = vi.fn(async (_round: number, _buf: any, _client: any) => "armor-ciphertext");
const timelockDecryptMock = vi.fn(async (_ciphertext: string, _client: any) => Buffer.from("decrypted"));

vi.mock("tlock-js", () => ({
  HttpCachingChain: HttpCachingChainMock,
  HttpChainClient: HttpChainClientMock,
  roundAt: roundAtMock,
  timelockEncrypt: timelockEncryptMock,
  timelockDecrypt: timelockDecryptMock,
  Buffer: { from: (b: Buffer) => b },
}));

const { tlockEncrypt, tlockDecrypt, resetTlockState } = await import("../../server/utils/tlock.js");

describe("tlock wrapper (mocked tlock-js)", () => {
  it("encrypts by computing the unlock round and delegating to timelockEncrypt", async () => {
    resetTlockState();
    const data = Buffer.from("secret");
    const unlockTime = new Date("2030-01-01T00:00:00Z");

    const result = await tlockEncrypt(data, unlockTime);

    expect(roundAtMock).toHaveBeenCalledWith(unlockTime.getTime(), chainInfoMock);
    expect(timelockEncryptMock).toHaveBeenCalledWith(42, data, expect.anything());
    expect(result).toEqual({ ciphertext: "armor-ciphertext", round: 42 });
  });

  it("decrypts by delegating to timelockDecrypt and wraps the result in a Buffer", async () => {
    const result = await tlockDecrypt("some-ciphertext");
    expect(timelockDecryptMock).toHaveBeenCalledWith("some-ciphertext", expect.anything());
    expect(Buffer.isBuffer(result)).toBe(true);
    expect(result.toString()).toBe("decrypted");
  });

  it("reuses the same chain/client across multiple calls instead of reconnecting", async () => {
    const callsBefore = HttpCachingChainMock.mock.calls.length;
    await tlockEncrypt(Buffer.from("a"), new Date());
    await tlockEncrypt(Buffer.from("b"), new Date());
    await tlockDecrypt("c");
    expect(HttpCachingChainMock.mock.calls.length).toBe(callsBefore);
  });
});
