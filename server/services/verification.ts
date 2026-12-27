import crypto from "node:crypto";
import type { Database } from "~~/server/utils/db";
import { computeFingerprint, verify as ecdsaVerify } from "~~/server/utils/crypto";
import { tlockDecrypt } from "~~/server/utils/tlock";
import { fingerprintScanSource, isValidToken } from "~~/server/utils/security";
import { ok } from "~~/server/utils/response";
import type {
  CloneRiskLevel,
  QRPayloadRow,
  VerificationResult,
} from "#shared/types";

export interface VerifySecureIdOptions {
  expectedDocumentHash?: string;
  token?: string;
  requireToken?: boolean;
  /** Set true for document/image uploads, do not write a scan_log row. */
  skipScanLog?: boolean;
}

interface ScanRiskRow {
  scan_count: number;
  unique_source_count: number;
  clone_risk_score: number;
  clone_risk_level: CloneRiskLevel;
  cloning_suspected: boolean;
}

// Pre-build the empty baseInfo to avoid recomputing on early exits.
function buildBaseInfo(payload: QRPayloadRow, publicKeyB64: string, risk: {
  scanCount: number;
  uniqueSourceCount: number;
  cloneRiskScore: number;
  cloneRiskLevel: CloneRiskLevel;
  cloningSuspected: boolean;
}) {
  return {
    document_hash: payload.document_hash,
    file_name: payload.file_name,
    file_size: payload.file_size,
    issued_at: payload.created_at,
    valid_from: payload.valid_from,
    valid_until: payload.valid_until,
    metadata: payload.metadata,
    signer_profile: {
      name: payload.signer_name || "",
      role: payload.signer_role || "",
      organization: payload.organization_name || "",
      email: payload.signer_email || "",
    },
    public_key_hex: Buffer.from(publicKeyB64, "base64").toString("hex"),
    public_key_fingerprint: payload.public_key_fingerprint || computeFingerprint(publicKeyB64),
    scan_count: risk.scanCount,
    unique_source_count: risk.uniqueSourceCount,
    clone_risk_score: risk.cloneRiskScore,
    clone_risk_level: risk.cloneRiskLevel,
    privacy_mode: "source_fingerprint" as const,
    cloning_suspected: risk.cloningSuspected,
  };
}

/** Verify a secure QR payload through replay, clone, time, signature, and hash checks. */
export async function verifySecureId(
  db: Database,
  secureId: string,
  sourceIP: string,
  options: VerifySecureIdOptions = {},
) {
  const requireToken = options.requireToken ?? true;

  // 1. Fetch payload
  let payload: QRPayloadRow | null = null;
  try {
    payload = await db.findQrPayload(secureId);
  } catch {
    payload = null;
  }

  if (!payload) {
    return ok<VerificationResult>({
      status: "error",
      message: "QR code not found in database",
    });
  }

  let publicKeyB64 = String(payload.public_key || "");

  // Fallback for rows issued before public_key snapshot migration.
  if (!publicKeyB64) {
    if (!payload.key_pair_id) {
      return ok<VerificationResult>({
        status: "error",
        message: "Public key not found",
      });
    }
    const keyPublicKey = await db
      .findPublicKeyByKeyPairId(payload.key_pair_id)
      .catch(() => null);
    if (!keyPublicKey) {
      return ok<VerificationResult>({
        status: "error",
        message: "Public key not found",
      });
    }
    publicKeyB64 = keyPublicKey;
  }

  // 2. Token validation (replay protection) — must happen before risk scoring.
  if (requireToken) {
    const token = options.token?.trim() || "";
    if (!token || !isValidToken(token)) {
      return ok<VerificationResult>({
        status: "replay_blocked",
        message: "Verification token is required. Please rescan the QR code.",
      });
    }
    const nowIso = new Date().toISOString();
    const tokenHash = crypto.createHash("sha256").update(token).digest("hex");

    // Atomic consume: only one request can claim the token.
    const consumed = await db
      .consumeVerificationToken(secureId, tokenHash, nowIso)
      .catch(() => false);

    if (!consumed) {
      return ok<VerificationResult>({
        status: "replay_blocked",
        message: "Invalid, expired, or already-used token. Please rescan the QR code.",
      });
    }
  }

  // 3. Risk scoring (only for real QR scans, not uploads)
  let scanCount = 0;
  let uniqueSourceCount = 0;
  let cloneRiskScore = 0;
  let cloneRiskLevel: CloneRiskLevel = "low";
  let cloningSuspected = false;

  if (!options.skipScanLog) {
    const sourceFingerprint = fingerprintScanSource(secureId, sourceIP);
    let scanRisk: ScanRiskRow | null;
    try {
      scanRisk = await db.recordQrScan(secureId, sourceFingerprint);
    } catch (error: any) {
      console.error("Failed to record scan risk:", error);
      return ok<VerificationResult>({
        status: "error",
        message: "Unable to record scan telemetry. Please try again shortly.",
      });
    }
    scanCount = scanRisk?.scan_count || 0;
    uniqueSourceCount = scanRisk?.unique_source_count || 0;
    cloneRiskScore = scanRisk?.clone_risk_score || 0;
    cloneRiskLevel = scanRisk?.clone_risk_level || "low";
    cloningSuspected = !!scanRisk?.cloning_suspected;
  }

  const risk = { scanCount, uniqueSourceCount, cloneRiskScore, cloneRiskLevel, cloningSuspected };
  const baseInfo = buildBaseInfo(payload, publicKeyB64, risk);

  // 4. Hash check (fast, before time window checks for uploaded documents)
  if (options.expectedDocumentHash && options.expectedDocumentHash !== payload.document_hash) {
    return ok<VerificationResult>({
      status: "tampered",
      message: "Document hash mismatch, uploaded file does not match the signed original",
      ...baseInfo,
    });
  }

  // 5. Time window checks (cheap comparisons, before expensive crypto)
  const now = new Date();
  const validFrom = new Date(payload.valid_from);
  const validUntil = new Date(payload.valid_until);

  if (now < validFrom) {
    return ok<VerificationResult>({
      status: "not_yet_valid",
      message: "Early access denied, document is not yet valid",
      ...baseInfo,
    });
  }
  if (now > validUntil) {
    return ok<VerificationResult>({
      status: "expired",
      message: "Access rejected, document validity has expired",
      ...baseInfo,
    });
  }

  // 6. Crypto verification — verify outer signature and timestamp binding BEFORE
  //    network tlock decryption so forged envelopes never trigger Drand calls.
  if (!Number.isSafeInteger(payload.timestamp)) {
    return ok<VerificationResult>({
      status: "tampered",
      message: "Outer timestamp is invalid, document may have been modified",
    });
  }

  const expectedTimestamp = Math.floor(validFrom.getTime() / 1000);
  if (payload.timestamp !== expectedTimestamp) {
    return ok<VerificationResult>({
      status: "tampered",
      message: "Outer timestamp does not match document validity start time",
    });
  }

  const timestampBuf = Buffer.alloc(8);
  timestampBuf.writeBigInt64LE(BigInt(payload.timestamp));
  const outerData = Buffer.concat([
    timestampBuf,
    Buffer.from(payload.encrypted_payload, "utf-8"),
  ]);
  const outerSig = Buffer.from(payload.outer_signature, "base64");

  const outerValid = ecdsaVerify(publicKeyB64, outerData, outerSig);
  if (!outerValid) {
    return ok<VerificationResult>({
      status: "tampered",
      message: "Outer signature is invalid, document may have been modified",
    });
  }

  let decrypted: Buffer;
  try {
    decrypted = await tlockDecrypt(payload.encrypted_payload);
  } catch (err: any) {
    const msg = String(err?.message || "").toLowerCase();
    const isRoundLocked =
      msg.includes("too early") ||
      msg.includes("not yet published") ||
      msg.includes("round") ||
      msg.includes("future") ||
      msg.includes("cannot decrypt");
    if (isRoundLocked) {
      return ok<VerificationResult>({
        status: "not_yet_valid",
        message: "Document cannot be verified yet, time-lock key has not been released",
        ...baseInfo,
      });
    }
    return ok<VerificationResult>({
      status: "error",
      message: "Time-lock decryption failed due to a network or decryption service error",
      ...baseInfo,
    });
  }

  // 7. Parse and verify inner payload: UUID(16) + Hash(32) + SigLen(2) + InnerSig(variable) + FileName
  if (decrypted.length < 50) {
    return ok<VerificationResult>({
      status: "tampered",
      message: "Inner payload is too short, data may be corrupted",
    });
  }

  const expectedUuidBytes = Buffer.from(secureId.replace(/-/g, ""), "hex");
  const innerUuidBytes = decrypted.subarray(0, 16);
  if (
    expectedUuidBytes.length !== 16 ||
    !crypto.timingSafeEqual(innerUuidBytes, expectedUuidBytes)
  ) {
    return ok<VerificationResult>({
      status: "tampered",
      message: "Inner payload identifier mismatch, document may have been substituted",
    });
  }

  const innerHash = decrypted.subarray(16, 48);
  const sigLen = decrypted.readUInt16BE(48);
  if (sigLen === 0 || 50 + sigLen > decrypted.length) {
    return ok<VerificationResult>({
      status: "tampered",
      message: "Inner signature framing is invalid, data may be corrupted",
    });
  }

  const innerSig = decrypted.subarray(50, 50 + sigLen);
  const innerFileName = decrypted.subarray(50 + sigLen).toString("utf-8");

  if (!ecdsaVerify(publicKeyB64, innerHash, innerSig)) {
    return ok<VerificationResult>({
      status: "tampered",
      message: "Inner signature is invalid, document may have been modified",
    });
  }

  if (innerHash.toString("hex") !== payload.document_hash) {
    return ok<VerificationResult>({
      status: "tampered",
      message: "Document hash mismatch, document content has been altered",
    });
  }

  if (innerFileName !== payload.file_name) {
    return ok<VerificationResult>({
      status: "tampered",
      message: "Document file name mismatch, metadata has been altered",
    });
  }

  // 8. Clone risk overrides authentic status when risk is high.
  if (cloneRiskLevel === "high") {
    return ok<VerificationResult>({
      status: "cloned",
      message: `QR code accepted but clone risk is high, score ${cloneRiskScore}/100 from ${uniqueSourceCount} unique sources.`,
      ...baseInfo,
    });
  }

  return ok<VerificationResult>({
    status: "authentic",
    message: "Document is verified and authentic",
    ...baseInfo,
  });
}
