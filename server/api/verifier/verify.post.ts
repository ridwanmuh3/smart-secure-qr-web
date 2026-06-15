import crypto from "node:crypto";
import { verify as ecdsaVerify } from "~~/server/utils/crypto";
import { tlockDecrypt } from "~~/server/utils/tlock";
import {
  fingerprintScanSource,
  isValidToken,
  isValidUuid,
} from "~~/server/utils/security";
import { getSupabaseClient } from "~~/server/utils/supabase";
import type {
  CloneRiskLevel,
  QRPayloadRow,
  VerificationResult,
} from "#shared/types";

/** Handle direct verification requests that submit secure_id and one-time token. */
export default defineEventHandler(async (event) => {
  const body = await readBody(event);
  let secureId = body?.secure_id?.trim() || "";
  let token = body?.token?.trim() || "";

  // Try parse secure_id + token when a full URL is provided.
  try {
    if (secureId.startsWith("http://") || secureId.startsWith("https://")) {
      const parsed = new URL(secureId);
      token = token || parsed.searchParams.get("token") || "";
    }
  } catch {}

  // Parse secure_id from URL format: /verify/UUID, /r/UUID, or full URL
  const urlMatch = secureId.match(/\/(?:verify|r)\/([0-9a-f-]{36})/i);
  if (urlMatch) secureId = urlMatch[1];

  // Also try raw UUID pattern
  const uuidMatch = secureId.match(
    /([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})/i,
  );
  if (uuidMatch) secureId = uuidMatch[1];

  if (!secureId || !isValidUuid(secureId)) return fail("secure_id is invalid");

  const sourceIP = getClientIP(event);
  return await verifySecureId(event, secureId, sourceIP, { token });
});

interface VerifySecureIdOptions {
  expectedDocumentHash?: string;
  token?: string;
  requireToken?: boolean;
  /** Set true for document/image uploads — do not write a scan_log row. */
  skipScanLog?: boolean;
}

interface ScanRiskRow {
  scan_count: number;
  unique_source_count: number;
  clone_risk_score: number;
  clone_risk_level: CloneRiskLevel;
  cloning_suspected: boolean;
}

/** Verify a secure QR payload through replay, clone, time, signature, and hash checks. */
export async function verifySecureId(
  event: any,
  secureId: string,
  sourceIP: string,
  options: VerifySecureIdOptions = {},
) {
  const client = await getSupabaseClient(event);
  const requireToken = options.requireToken ?? true;

  // Get payload fields used by verification without loading unused columns.
  const { data: payloadData, error } = await client
    .from("qr_payloads")
    .select(
      [
        "secure_id",
        "document_hash",
        "file_name",
        "file_size",
        "encrypted_payload",
        "outer_signature",
        "timestamp",
        "key_pair_id",
        "public_key",
        "metadata",
        "signer_name",
        "signer_role",
        "organization_name",
        "signer_email",
        "valid_from",
        "valid_until",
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

  // One-time token validation for URL-based scans (replay/cloning mitigation).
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

  // Only log and compute cloning metrics for real QR scans (camera / /r/:id redirect).
  // Document and image uploads must pass skipScanLog:true so they don't inflate the counter.
  let scanCount = 0;
  let uniqueSourceCount = 0;
  let cloneRiskScore = 0;
  let cloneRiskLevel: CloneRiskLevel = "low";
  let cloningSuspected = false;

  if (!options.skipScanLog) {
    const sourceFingerprint = fingerprintScanSource(secureId, sourceIP);
    const { data: riskRows, error: riskError } = await client.rpc(
      "record_qr_scan",
      {
        p_secure_id: secureId,
        p_source_fingerprint: sourceFingerprint,
      },
    );

    if (riskError) {
      return ok<VerificationResult>({
        status: "error",
        message: `Failed to record scan risk: ${riskError.message}`,
      });
    }

    const scanRisk = (Array.isArray(riskRows) ? riskRows[0] : riskRows) as
      | ScanRiskRow
      | undefined;
    scanCount = scanRisk?.scan_count || 0;
    uniqueSourceCount = scanRisk?.unique_source_count || 0;
    cloneRiskScore = scanRisk?.clone_risk_score || 0;
    cloneRiskLevel = scanRisk?.clone_risk_level || "low";
    cloningSuspected = !!scanRisk?.cloning_suspected;
  }

  const now = new Date();
  const validFrom = new Date(payload.valid_from);
  const validUntil = new Date(payload.valid_until);

  const baseInfo = {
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
    scan_count: scanCount,
    unique_ip_count: uniqueSourceCount,
    unique_source_count: uniqueSourceCount,
    clone_risk_score: cloneRiskScore,
    clone_risk_level: cloneRiskLevel,
    privacy_mode: "source_fingerprint" as const,
    cloning_suspected: cloningSuspected,
  };

  // If caller provides uploaded file hash, enforce content integrity against signed hash.
  if (
    options.expectedDocumentHash &&
    options.expectedDocumentHash !== payload.document_hash
  ) {
    return ok<VerificationResult>({
      status: "tampered",
      message:
        "Document hash mismatch — uploaded file does not match the signed original",
      ...baseInfo,
    });
  }

  // Check time window
  if (now < validFrom) {
    return ok<VerificationResult>({
      status: "not_yet_valid",
      message: "Early access denied — document is not yet valid",
      ...baseInfo,
    });
  }

  if (now > validUntil) {
    return ok<VerificationResult>({
      status: "expired",
      message: "Access rejected — document validity has expired",
      ...baseInfo,
    });
  }

  // Verify outer signature
  const timestampBuf = Buffer.alloc(8);
  timestampBuf.writeBigInt64LE(BigInt(payload.timestamp));
  const encPayload = Buffer.from(payload.encrypted_payload, "utf-8");
  const outerData = Buffer.concat([timestampBuf, encPayload]);
  const outerSig = Buffer.from(payload.outer_signature, "base64");

  if (!ecdsaVerify(publicKeyB64, outerData, outerSig)) {
    return ok<VerificationResult>({
      status: "tampered",
      message: "Outer signature is invalid — document may have been modified",
    });
  }

  // Decrypt time-locked payload
  let decrypted: Buffer;
  try {
    decrypted = await tlockDecrypt(payload.encrypted_payload);
  } catch {
    return ok<VerificationResult>({
      status: "not_yet_valid",
      message:
        "Document cannot be verified yet — time-lock key has not been released",
      ...baseInfo,
    });
  }

  // Parse inner payload: UUID(16) + Hash(32) + SigLen(2) + InnerSig(variable) + FileName
  if (decrypted.length < 50) {
    return ok<VerificationResult>({
      status: "tampered",
      message: "Inner payload is too short — data may be corrupted",
    });
  }

  const innerHash = decrypted.subarray(16, 48);
  const sigLen = decrypted.readUInt16BE(48);
  const innerSig = decrypted.subarray(50, 50 + sigLen);

  // Verify inner signature
  if (!ecdsaVerify(publicKeyB64, innerHash, innerSig)) {
    return ok<VerificationResult>({
      status: "tampered",
      message: "Inner signature is invalid — document may have been modified",
    });
  }

  // Verify hash match
  if (innerHash.toString("hex") !== payload.document_hash) {
    return ok<VerificationResult>({
      status: "tampered",
      message: "Document hash mismatch — document content has been altered",
    });
  }

  if (cloneRiskLevel === "high") {
    return ok<VerificationResult>({
      status: "cloned",
      message: `QR code accepted but clone risk is high — score ${cloneRiskScore}/100 from ${uniqueSourceCount} unique sources.`,
      ...baseInfo,
    });
  }

  return ok<VerificationResult>({
    status: "authentic",
    message: "Document is verified and authentic",
    ...baseInfo,
  });
}
