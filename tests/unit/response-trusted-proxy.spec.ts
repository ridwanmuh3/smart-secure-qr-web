import { describe, it, expect, vi } from "vitest";

function fakeEvent(headers: Record<string, string>, remoteAddress: string) {
  return {
    node: { req: { headers, socket: { remoteAddress } } },
  } as any;
}

// getClientIP reads NUXT_TRUSTED_PROXY once at module load, so this file
// sets the env var and re-imports fresh (vi.resetModules) rather than
// sharing the module instance tests/unit/response.spec.ts already cached
// with the opposite value.
describe("response: getClientIP (trusted proxy enabled)", () => {
  it("prefers x-forwarded-for, falls back to x-real-ip, then to the socket address", async () => {
    process.env.NUXT_TRUSTED_PROXY = "true";
    vi.resetModules();
    try {
      const { getClientIP } = await import("../../server/utils/response.js");

      expect(getClientIP(fakeEvent({ "x-forwarded-for": "9.9.9.9, 8.8.8.8" }, "1.2.3.4"))).toBe(
        "9.9.9.9",
      );
      expect(getClientIP(fakeEvent({ "x-real-ip": "7.7.7.7" }, "1.2.3.4"))).toBe("7.7.7.7");
      expect(getClientIP(fakeEvent({}, "1.2.3.4"))).toBe("1.2.3.4");
    } finally {
      delete process.env.NUXT_TRUSTED_PROXY;
    }
  });
});
