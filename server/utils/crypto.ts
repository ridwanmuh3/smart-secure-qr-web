import crypto from "node:crypto";

// ─── KeyObject cache ───
// Avoid re-parsing DER/B64 on every sign/verify call.
// P-256 PKCS8 private keys are ~121 bytes; SPKI public keys ~91 bytes.
// Bounded by number of distinct key strings seen per process lifetime.

const MAX_KEY_CACHE_SIZE = 256;
const _privKeyCache = new Map<string, crypto.KeyObject>();
const _pubKeyCache = new Map<string, crypto.KeyObject>();

function _cacheSet<K, V>(cache: Map<K, V>, key: K, value: V): void {
  if (cache.size >= MAX_KEY_CACHE_SIZE) {
    const oldest = cache.keys().next().value;
    if (oldest !== undefined) cache.delete(oldest);
  }
  cache.set(key, value);
}

/** Parse and cache a base64 PKCS8 private key for repeated signing. */
function _getPrivKey(privateKeyB64: string): crypto.KeyObject {
  let k = _privKeyCache.get(privateKeyB64);
  if (!k) {
    const der = Buffer.from(privateKeyB64, "base64");
    k = crypto.createPrivateKey({ key: der, format: "der", type: "pkcs8" });
    assertP256KeyObject(k);
    _cacheSet(_privKeyCache, privateKeyB64, k);
  }
  return k;
}

/** Parse and cache a raw base64 P-256 public key for repeated verification. */
function _getPubKey(publicKeyB64: string): crypto.KeyObject {
  let k = _pubKeyCache.get(publicKeyB64);
  if (!k) {
    const raw = Buffer.from(publicKeyB64, "base64");
    const spki = wrapRawPublicKey(raw);
    k = crypto.createPublicKey({ key: spki, format: "der", type: "spki" });
    assertP256KeyObject(k);
    _cacheSet(_pubKeyCache, publicKeyB64, k);
  }
  return k;
}

// ─── SHA3-256 Hashing ───

/** Hash document bytes with SHA3-256 using chunked updates to bound copy size. */
export function hashSHA3(data: Buffer): string {
  const hash = crypto.createHash("sha3-256");
  const chunkSize = 64 * 1024;

  for (let i = 0; i < data.length; i += chunkSize) {
    hash.update(data.subarray(i, i + chunkSize));
  }

  return hash.digest("hex");
}

// ─── ECDSA P-256 Key Generation ───

export interface KeyPair {
  publicKeyB64: string;
  privateKeyB64: string;
}

/** Generate an ECDSA P-256 key pair and expose raw/base64 values for storage. */
export async function generateKeyPair(): Promise<KeyPair> {
  return new Promise<KeyPair>((resolve, reject) => {
    crypto.generateKeyPair(
      "ec",
      {
        namedCurve: "P-256",
      },
      (err, publicKey, privateKey) => {
        if (err) return reject(err);

        const pubDer = publicKey.export({ type: "spki", format: "der" });
        const privDer = privateKey.export({ type: "pkcs8", format: "der" });

        // Extract raw uncompressed public key (65 bytes) from SPKI DER
        // P-256 SPKI structure: SEQUENCE { SEQUENCE { OID, OID }, BIT STRING { 0x04 || x || y } }
        const rawPub = extractRawPublicKey(pubDer);

        resolve({
          publicKeyB64: rawPub.toString("base64"),
          privateKeyB64: Buffer.from(privDer).toString("base64"),
        });
      },
    );
  });
}

// ─── ECDSA P-256 Signing (SHA-256) ───

/**
 * Sign bytes with ECDSA P-256 using the stored private key.
 * Synchronous by design: a Promise is always truthy, so an unawaited
 * `!sign(...)`/`!verify(...)` boolean check would silently pass.
 */
export function sign(privateKeyB64: string, data: Buffer): Buffer {
  return crypto.sign("sha256", data, _getPrivKey(privateKeyB64));
}

/** Verify ECDSA P-256 signature bytes against the stored public key. */
export function verify(
  publicKeyB64: string,
  data: Buffer,
  signature: Buffer,
): boolean {
  if (!publicKeyB64 || signature.length === 0) return false;
  try {
    return crypto.verify("sha256", data, _getPubKey(publicKeyB64), signature);
  } catch {
    return false;
  }
}

// ─── Key Fingerprint ───

/** Compute short display fingerprint from a raw public key. */
export function computeFingerprint(publicKeyB64: string): string {
  const raw = Buffer.from(publicKeyB64, "base64");
  const hash = crypto.createHash("sha256").update(raw).digest("hex");
  return hash.substring(0, 8);
}

// ─── PEM Export / Import ───

/** Convert raw base64 public key storage format to PEM for download/import. */
export function publicKeyToPEM(publicKeyB64: string): string {
  const rawPub = Buffer.from(publicKeyB64, "base64");
  const spkiDer = wrapRawPublicKey(rawPub);
  const keyObj = crypto.createPublicKey({
    key: spkiDer,
    format: "der",
    type: "spki",
  });
  return keyObj.export({ type: "spki", format: "pem" }) as string;
}

/** Convert stored PKCS8 private key DER to PEM for download/import. */
export function privateKeyToPEM(privateKeyB64: string): string {
  const privDer = Buffer.from(privateKeyB64, "base64");
  const keyObj = crypto.createPrivateKey({
    key: privDer,
    format: "der",
    type: "pkcs8",
  });
  return keyObj.export({ type: "pkcs8", format: "pem" }) as string;
}

/** Import a PEM public key and normalize it to raw base64 storage format. */
export function importPublicKeyPEM(pem: string): { publicKeyB64: string } {
  const keyObj = crypto.createPublicKey(pem);
  assertP256KeyObject(keyObj);
  const der = keyObj.export({ type: "spki", format: "der" });
  const rawPub = extractRawPublicKey(der);
  return { publicKeyB64: rawPub.toString("base64") };
}

/** Import a PEM private key and derive both public/private storage values. */
export function importPrivateKeyPEM(pem: string): {
  publicKeyB64: string;
  privateKeyB64: string;
} {
  const privObj = crypto.createPrivateKey(pem);
  assertP256KeyObject(privObj);
  const privDer = privObj.export({ type: "pkcs8", format: "der" });

  // Derive public key from private key
  const pubObj = crypto.createPublicKey(privObj);
  assertP256KeyObject(pubObj);
  const pubDer = pubObj.export({ type: "spki", format: "der" });
  const rawPub = extractRawPublicKey(pubDer);

  return {
    publicKeyB64: rawPub.toString("base64"),
    privateKeyB64: Buffer.from(privDer).toString("base64"),
  };
}

// ─── DER Helpers for P-256 ───

// P-256 SPKI prefix (for uncompressed 65-byte public key):
// SEQUENCE { SEQUENCE { OID 1.2.840.10045.2.1, OID 1.2.840.10045.3.1.7 }, BIT STRING }
const P256_SPKI_PREFIX = Buffer.from(
  "3059301306072a8648ce3d020106082a8648ce3d030107034200",
  "hex",
);
const P256_UNCOMPRESSED_POINT_LENGTH = 65;

/** Reject non-EC or non-P-256 key objects before extracting or caching bytes. */
function assertP256KeyObject(keyObj: crypto.KeyObject): void {
  if (keyObj.asymmetricKeyType !== "ec") {
    throw new Error("Only ECDSA P-256 keys are supported");
  }
  const curve = keyObj.asymmetricKeyDetails?.namedCurve;
  if (curve !== "prime256v1" && curve !== "P-256") {
    throw new Error(`Unsupported EC curve: ${curve ?? "unknown"} (expected P-256)`);
  }
}

/** Wrap raw P-256 point bytes with SPKI DER prefix for Node crypto. */
function wrapRawPublicKey(rawPub: Buffer): Buffer {
  if (rawPub.length !== P256_UNCOMPRESSED_POINT_LENGTH || rawPub[0] !== 0x04) {
    throw new Error("Invalid raw uncompressed P-256 public key");
  }
  return Buffer.concat([P256_SPKI_PREFIX, rawPub]);
}

/** Extract raw uncompressed P-256 point bytes from SPKI DER. */
function extractRawPublicKey(spkiDer: Buffer): Buffer {
  const expectedLength = P256_SPKI_PREFIX.length + P256_UNCOMPRESSED_POINT_LENGTH;
  if (
    spkiDer.length !== expectedLength ||
    !spkiDer.subarray(0, P256_SPKI_PREFIX.length).equals(P256_SPKI_PREFIX) ||
    spkiDer[P256_SPKI_PREFIX.length] !== 0x04
  ) {
    throw new Error("SPKI DER is not an uncompressed ECDSA P-256 public key");
  }
  return spkiDer.subarray(P256_SPKI_PREFIX.length);
}
