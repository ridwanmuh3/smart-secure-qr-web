import { describe, it, expect } from "vitest";
import { randomBytes, randomUUID } from "node:crypto";
import {
  isValidUuid,
  isValidToken,
  normalizeScanSource,
  fingerprintScanSource,
  parseSecureId,
} from "../../server/utils/security.js";

describe("security: isValidUuid", () => {
  it("accepts a canonical UUID", () => {
    expect(isValidUuid(randomUUID())).toBe(true);
  });
  it("rejects empty and malformed strings", () => {
    expect(isValidUuid("")).toBe(false);
    expect(isValidUuid("not-a-uuid")).toBe(false);
    expect(isValidUuid("123")).toBe(false);
  });
});

describe("security: isValidToken", () => {
  it("accepts base64url token ≥ 16 chars", () => {
    const tok = randomBytes(24).toString("base64url");
    expect(isValidToken(tok)).toBe(true);
  });
  it("rejects short, long, and invalid-charset tokens", () => {
    expect(isValidToken("short")).toBe(false);
    expect(isValidToken("a".repeat(200))).toBe(false);
    expect(isValidToken("bad chars !!")).toBe(false);
  });
});

describe("security: scan source fingerprint", () => {
  it("normalizes IPv4 source to /24 prefix", () => {
    expect(normalizeScanSource("::ffff:192.168.10.25")).toBe("192.168.10.0/24");
  });

  it("normalizes IPv6 source to /48 prefix", () => {
    expect(normalizeScanSource("2001:db8:abcd:0012:0000:0000:0000:0001")).toBe(
      "2001:db8:abcd:0012::/48",
    );
  });

  it("falls back to 'unknown' for an empty source", () => {
    expect(normalizeScanSource("")).toBe("unknown");
    expect(normalizeScanSource("   ")).toBe("unknown");
  });

  it("lowercases non-IP fallback values", () => {
    expect(normalizeScanSource("Some-Proxy-Header")).toBe("some-proxy-header");
  });

  it("produces stable fingerprint per secure_id and source", () => {
    const secureId = randomUUID();
    const a = fingerprintScanSource(secureId, "203.0.113.10");
    const b = fingerprintScanSource(secureId, "203.0.113.20");
    const c = fingerprintScanSource(randomUUID(), "203.0.113.10");

    expect(a).toBe(b);
    expect(a).not.toBe(c);
    expect(a).toMatch(/^[0-9a-f]{64}$/);
  });
});

describe("security: parseSecureId", () => {
  it("extracts the id from a /verify/:id path", () => {
    const id = randomUUID();
    expect(parseSecureId(`/verify/${id}`)).toBe(id);
  });

  it("extracts the id from a /r/:id path", () => {
    const id = randomUUID();
    expect(parseSecureId(`/r/${id}`)).toBe(id);
  });

  it("extracts the id from a full URL", () => {
    const id = randomUUID();
    expect(parseSecureId(`https://example.test/verify/${id}?token=abc`)).toBe(id);
  });

  it("extracts a bare UUID with no surrounding path", () => {
    const id = randomUUID();
    expect(parseSecureId(id)).toBe(id);
    expect(parseSecureId(`some prefix ${id} some suffix`)).toBe(id);
  });

  it("returns the input unchanged when no UUID pattern is found", () => {
    expect(parseSecureId("not-a-uuid-at-all")).toBe("not-a-uuid-at-all");
  });
});
