import crypto from "node:crypto";
import type { SupabaseClient } from "@supabase/supabase-js";
import { verify as ecdsaVerify } from "~~/server/utils/crypto";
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
  client: SupabaseClient,
  secureId: string,
  sourceIP: string,
  options: VerifySecureIdOptions = {},
) {
  const requireToken = options.requireToken ?? true;

  // 1. Fetch payload
  const { data: payloadData, error } = await client
    .from("qr_payloads")
    .select(
      [
        "secure_id", "document_hash", "file_name", "file_size",
        "encrypted_payload", "outer_signature", "timestamp", "key_pair_id",
        "public_key", "metadata", "signer_name", "signer_role",
        "organization_name", "signer_email", "valid_from", "valid_until",
        "created_at",
      ].join(", "),
    )
    .eq("secure_id", secureId)
    .single();
  const payload = payloadData as QRPayloadRow | null;

  if (error || !payload) {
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
    const { data: keyRow } = await client
      .from("key_pairs")
      .select("public_key")
      .eq("id", payload.key_pair_id)
      .single();
    if (!keyRow?.public_key) {
      return ok<VerificationResult>({
        status: "error",
        message: "Public key not found",
      });
    }
    publicKeyB64 = keyRow.public_key;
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
    const { data: consumeRows } = await client
      .from("verification_tokens")
      .update({ consumed_at: nowIso })
      .eq("secure_id", secureId)
      .eq("token_hash", tokenHash)
      .is("consumed_at", null)
      .gt("expires_at", nowIso)
      .select("id");

    if (!consumeRows?.length) {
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
    const { data: riskRows, error: riskError } = await client.rpc("record_qr_scan", {
      p_secure_id: secureId,
      p_source_fingerprint: sourceFingerprint,
    });
    if (riskError) {
      return ok<VerificationResult>({
        status: "error",
        message: `Failed to record scan risk: ${riskError.message}`,
      });
    }
    const scanRisk = (Array.isArray(riskRows) ? riskRows[0] : riskRows) as ScanRiskRow | undefined;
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

  // 6. Crypto verification — outer signature and tlock decrypt are independent,
  //    run in parallel to save one network roundtrip (~60ms on drand).
  const timestampBuf = Buffer.alloc(8);
  timestampBuf.writeBigInt64LE(BigInt(payload.timestamp));
  const outerData = Buffer.concat([
    timestampBuf,
    Buffer.from(payload.encrypted_payload, "utf-8"),
  ]);
  const outerSig = Buffer.from(payload.outer_signature, "base64");

  const [outerValid, decrypted] = await Promise.all([
    Promise.resolve(ecdsaVerify(publicKeyB64, outerData, outerSig)),
    tlockDecrypt(payload.encrypted_payload).catch(() => null),
  ]);

  if (!outerValid) {
    return ok<VerificationResult>({
      status: "tampered",
      message: "Outer signature is invalid, document may have been modified",
    });
  }

  if (!decrypted) {
    return ok<VerificationResult>({
      status: "not_yet_valid",
      message: "Document cannot be verified yet, time-lock key has not been released",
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

  const innerHash = decrypted.subarray(16, 48);
  const sigLen = decrypted.readUInt16BE(48);
  const innerSig = decrypted.subarray(50, 50 + sigLen);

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
