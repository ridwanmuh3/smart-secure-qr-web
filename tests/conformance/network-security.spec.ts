import { describe, it, expect } from "vitest";
import { randomUUID } from "node:crypto";
import {
  normalizeScanSource,
  fingerprintScanSource,
  parseSecureId,
  isValidUuid,
  isValidToken,
  sanitizeFilenameSegment,
} from "../../server/utils/security.js";

describe("conformance: RFC 4291 / 5952 IPv4 & IPv6 subnet normalization", () => {
  it("normalizes all equivalent IPv6 representations of the same /48 to identical canonical strings", () => {
    const equivalents = [
      "2001:0db8:abcd:0012:0000:0000:0000:0001",
      "2001:db8:abcd:12::1",
      "2001:DB8:ABCD:ffff::dead:beef",
      "2001:0db8:abcd::",
    ];
    for (const addr of equivalents) {
      expect(normalizeScanSource(addr)).toBe("2001:db8:abcd::/48");
    }
  });

  it("does NOT collapse distinct IPv6 /48 prefixes that differ in zero-compressed groups", () => {
    expect(normalizeScanSource("2001:db8::1")).toBe("2001:db8:0::/48");
    expect(normalizeScanSource("2001:db8:1::1")).toBe("2001:db8:1::/48");
    expect(normalizeScanSource("2001:db8::1")).not.toBe(normalizeScanSource("2001:db8:1::1"));
    expect(normalizeScanSource("::1")).toBe("0:0:0::/48");
    expect(normalizeScanSource("0:0:0:0:0:0:0:1")).toBe("0:0:0::/48");
  });

  it("normalizes all IPv4 and IPv4-mapped IPv6 forms (any case, hex or dotted) identically to /24", () => {
    const equivalents = [
      "192.0.2.10",
      "192.0.2.254",
      "::ffff:192.0.2.42",
      "::FFFF:192.0.2.99",
      "0:0:0:0:0:ffff:192.0.2.1",
      "0:0:0:0:0:FFFF:c000:0201",
    ];
    for (const addr of equivalents) {
      expect(normalizeScanSource(addr)).toBe("192.0.2.0/24");
    }

    const id = randomUUID();
    const fingerprints = new Set(equivalents.map((ip) => fingerprintScanSource(id, ip)));
    expect(fingerprints.size).toBe(1);
  });
});

describe("conformance: parseSecureId & UUID/token validators", () => {
  it("never gets hijacked by 36 non-UUID hex/hyphen chars in /verify/ or /r/ path", () => {
    const realId = randomUUID();
    const trap = `/verify/${"-".repeat(36)}?fallback=${realId}`;
    expect(parseSecureId(trap)).toBe(realId);
    expect(isValidUuid(parseSecureId(trap))).toBe(true);
  });

  it("extracts canonical UUID from /r/:id and /verify/:id with query/fragment", () => {
    const id = randomUUID();
    expect(parseSecureId(`https://app.test/r/${id}?foo=bar#baz`)).toBe(id);
    expect(parseSecureId(`https://app.test/verify/${id}?token=abc123`)).toBe(id);
    expect(parseSecureId(`/r/${id}`)).toBe(id);
  });

  it("enforces token character set and exact length bounds [16, 128]", () => {
    expect(isValidToken("a".repeat(15))).toBe(false);
    expect(isValidToken("a".repeat(16))).toBe(true);
    expect(isValidToken("a".repeat(128))).toBe(true);
    expect(isValidToken("a".repeat(129))).toBe(false);
    expect(isValidToken("A".repeat(16) + "+/=")).toBe(false);
  });
});

describe("conformance: Content-Disposition filename sanitization", () => {
  it("strips header injection, CRLF, quotes, slashes, and null bytes", () => {
    const malicious = `evil"\r\nX-Injected: yes; filename="../../etc/passwd\0`;
    const safe = sanitizeFilenameSegment(malicious);
    expect(safe).not.toMatch(/[\r\n\0"\\/;]/);
    expect(safe.length).toBeGreaterThan(0);
    expect(safe.length).toBeLessThanOrEqual(64);
  });

  it("returns fallback when input has no safe characters", () => {
    expect(sanitizeFilenameSegment('"""///...\r\n', "key")).toBe("key");
  });
});
