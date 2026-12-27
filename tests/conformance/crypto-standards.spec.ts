import { describe, it, expect } from "vitest";
import crypto from "node:crypto";
import {
  hashSHA3,
  generateKeyPair,
  sign,
  verify,
  computeFingerprint,
  publicKeyToPEM,
  privateKeyToPEM,
  importPublicKeyPEM,
  importPrivateKeyPEM,
} from "../../server/utils/crypto.js";

describe("conformance: NIST FIPS 202 SHA3-256 test vectors", () => {
  const vectors: Array<{ label: string; input: Buffer; expected: string }> = [
    {
      label: "empty message",
      input: Buffer.from("", "utf-8"),
      expected: "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a",
    },
    {
      label: '3-byte message "abc"',
      input: Buffer.from("abc", "utf-8"),
      expected: "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532",
    },
    {
      label: "448-bit NIST vector",
      input: Buffer.from("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", "utf-8"),
      expected: "41c0dba2a9d6240849100376a8235e2c82e1b9998a999e21db32dd97496d3376",
    },
    {
      label: "896-bit NIST vector",
      input: Buffer.from(
        "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
        "utf-8",
      ),
      expected: "916f6061fe879741ca6469b43971dfdb28b1a32dc36cb3254e812be27aad1d18",
    },
    {
      label: "1,000,000 'a' NIST long-message vector (crosses 15+ 64KB chunks)",
      input: Buffer.alloc(1_000_000, "a"),
      expected: "5c8875ae474a3634ba4fd55ec85bffd661f32aca75c6d699d0cdcb6c115891c1",
    },
  ];

  for (const v of vectors) {
    it(`matches FIPS 202 vector: ${v.label}`, () => {
      expect(hashSHA3(v.input)).toBe(v.expected);
    });
  }
});

describe("conformance: FIPS 186-5 / SEC 1 ECDSA P-256 key & signature rules", () => {
  it("generates uncompressed SEC 1 P-256 point (0x04 || X || Y) with standard SPKI OIDs", async () => {
    const kp = await generateKeyPair();
    const raw = Buffer.from(kp.publicKeyB64, "base64");
    expect(raw.length).toBe(65);
    expect(raw[0]).toBe(0x04);

    const pem = publicKeyToPEM(kp.publicKeyB64);
    const keyObj = crypto.createPublicKey(pem);
    expect(keyObj.asymmetricKeyType).toBe("ec");
    expect(keyObj.asymmetricKeyDetails?.namedCurve).toBe("prime256v1");

    // Independent Node crypto verification against exported PEM
    const msg = Buffer.from("fips-186-5-interop-message");
    const sig = sign(kp.privateKeyB64, msg);
    expect(crypto.verify("sha256", msg, keyObj, sig)).toBe(true);

    // Fingerprint matches SHA-256(raw 65-byte point)[0..8]
    const expectedFp = crypto.createHash("sha256").update(raw).digest("hex").slice(0, 8);
    expect(computeFingerprint(kp.publicKeyB64)).toBe(expectedFp);
  });

  it("rejects non-P-256 keys on import (RSA, Ed25519, P-384, P-521, secp256k1)", () => {
    const unsupportedKeySpecs: Array<{ label: string; gen: () => { pub: string; priv: string } }> = [
      {
        label: "RSA-2048",
        gen: () => {
          const k = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
          return {
            pub: k.publicKey.export({ type: "spki", format: "pem" }) as string,
            priv: k.privateKey.export({ type: "pkcs8", format: "pem" }) as string,
          };
        },
      },
      {
        label: "Ed25519",
        gen: () => {
          const k = crypto.generateKeyPairSync("ed25519");
          return {
            pub: k.publicKey.export({ type: "spki", format: "pem" }) as string,
            priv: k.privateKey.export({ type: "pkcs8", format: "pem" }) as string,
          };
        },
      },
      {
        label: "ECDSA P-384",
        gen: () => {
          const k = crypto.generateKeyPairSync("ec", { namedCurve: "secp384r1" });
          return {
            pub: k.publicKey.export({ type: "spki", format: "pem" }) as string,
            priv: k.privateKey.export({ type: "pkcs8", format: "pem" }) as string,
          };
        },
      },
      {
        label: "ECDSA P-521",
        gen: () => {
          const k = crypto.generateKeyPairSync("ec", { namedCurve: "secp521r1" });
          return {
            pub: k.publicKey.export({ type: "spki", format: "pem" }) as string,
            priv: k.privateKey.export({ type: "pkcs8", format: "pem" }) as string,
          };
        },
      },
      {
        label: "ECDSA secp256k1",
        gen: () => {
          const k = crypto.generateKeyPairSync("ec", { namedCurve: "secp256k1" });
          return {
            pub: k.publicKey.export({ type: "spki", format: "pem" }) as string,
            priv: k.privateKey.export({ type: "pkcs8", format: "pem" }) as string,
          };
        },
      },
    ];

    for (const spec of unsupportedKeySpecs) {
      const { pub, priv } = spec.gen();
      expect(() => importPublicKeyPEM(pub), `public ${spec.label} must be rejected`).toThrow();
      expect(() => importPrivateKeyPEM(priv), `private ${spec.label} must be rejected`).toThrow();
    }
  });

  it("verify() safely returns false (never throws) on invalid public keys or malformed DER signatures", async () => {
    const kp = await generateKeyPair();
    const msg = Buffer.from("payload");
    const validSig = sign(kp.privateKeyB64, msg);

    // Invalid public key representations
    expect(verify("", msg, validSig)).toBe(false);
    expect(verify("not-base64!!!", msg, validSig)).toBe(false);
    expect(verify(Buffer.alloc(33, 0x02).toString("base64"), msg, validSig)).toBe(false); // compressed
    expect(verify(Buffer.alloc(65, 0x04).toString("base64"), msg, validSig)).toBe(false); // off-curve point
    expect(verify(Buffer.alloc(64, 0x04).toString("base64"), msg, validSig)).toBe(false); // wrong length

    // Empty / mutated DER signatures
    expect(verify(kp.publicKeyB64, msg, Buffer.alloc(0))).toBe(false);
    for (let i = 0; i < validSig.length; i++) {
      const flipped = Buffer.from(validSig);
      flipped[i] = flipped[i]! ^ 0x01;
      expect(verify(kp.publicKeyB64, msg, flipped)).toBe(false);
    }

    // Trailing garbage byte appended to valid DER signature must fail
    const withTrailing = Buffer.concat([validSig, Buffer.from([0x00])]);
    expect(verify(kp.publicKeyB64, msg, withTrailing)).toBe(false);
  });

  it("PEM roundtrip preserves exact key bytes for both public and private P-256 keys", async () => {
    const kp = await generateKeyPair();
    const pubPem = publicKeyToPEM(kp.publicKeyB64);
    const privPem = privateKeyToPEM(kp.privateKeyB64);

    expect(importPublicKeyPEM(pubPem).publicKeyB64).toBe(kp.publicKeyB64);
    const reimportedPriv = importPrivateKeyPEM(privPem);
    expect(reimportedPriv.publicKeyB64).toBe(kp.publicKeyB64);
    expect(reimportedPriv.privateKeyB64).toBe(kp.privateKeyB64);
  });
});
