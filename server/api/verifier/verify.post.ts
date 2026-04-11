import crypto from "node:crypto";
import { verify as ecdsaVerify } from "~~/server/utils/crypto";
import { tlockDecrypt } from "~~/server/utils/tlock";
import { requireUserId } from "~~/server/utils/auth";
import { isValidToken, isValidUuid } from "~~/server/utils/security";
import { getSupabaseClient } from "~~/server/utils/supabase";
import type { VerificationResult } from "#shared/types";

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

export async function verifySecureId(
  event: any,
  secureId: string,
  sourceIP: string,
  options: VerifySecureIdOptions = {},
) {
  await requireUserId(event);
  const client = await getSupabaseClient(event);
  const requireToken = options.requireToken ?? true;

  // Get payload
  const { data: payload, error } = await client
    .from("qr_payloads")
    .select("*")
    .eq("secure_id", secureId)
    .single();

  if (error || !payload) {
    return ok<VerificationResult>({
      status: "error",
      message: "QR code not found in database",
    });
  }

  // Get public key
  const { data: keyRow } = await client
    .from("key_pairs")
    .select("public_key")
    .eq("id", payload.key_pair_id)
    .single();

  if (!keyRow) {
    return ok<VerificationResult>({
      status: "error",
      message: "Public key not found",
    });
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

    const tokenHash = crypto.createHash("sha256").update(token).digest("hex");
    const { data: tokenRow } = await client
      .from("verification_tokens")
      .select("id, expires_at, consumed_at")
      .eq("secure_id", secureId)
      .eq("token_hash", tokenHash)
      .maybeSingle();

    if (!tokenRow) {
      return ok<VerificationResult>({
        status: "replay_blocked",
        message: "Invalid verification token. Please rescan the QR code.",
      });
    }

    const nowIso = new Date().toISOString();
    if (tokenRow.consumed_at) {
      return ok<VerificationResult>({
        status: "replay_blocked",
        message: "This token has already been used. Please rescan the QR code.",
      });
    }
    if (tokenRow.expires_at <= nowIso) {
      return ok<VerificationResult>({
        status: "replay_blocked",
        message: "Verification token expired. Please rescan the QR code.",
      });
    }

    // Atomic consume: only one request can claim the token.
    const { data: consumeRows } = await client
      .from("verification_tokens")
      .update({ consumed_at: nowIso })
      .eq("id", tokenRow.id)
      .is("consumed_at", null)
      .gt("expires_at", nowIso)
      .select("id");

    if (!consumeRows?.length) {
      return ok<VerificationResult>({
        status: "replay_blocked",
        message: "Token is no longer valid. Please rescan the QR code.",
      });
    }
  }

  // Only log and compute cloning metrics for real QR scans (camera / /r/:id redirect).
  // Document and image uploads must pass skipScanLog:true so they don't inflate the counter.
  let scanCount = 0;
  let uniqueIPCount = 0;
  let cloningSuspected = false;

  if (!options.skipScanLog) {
    await client
      .from("scan_logs")
      .insert({ secure_id: secureId, source_ip: sourceIP });

    const { data: scanRows } = await client
      .from("scan_logs")
      .select("source_ip")
      .eq("secure_id", secureId);

    scanCount = scanRows?.length || 0;
    const uniqueIPs = new Set(scanRows?.map((r) => r.source_ip).filter(Boolean) || []);
    uniqueIPCount = uniqueIPs.size;
    // Flag as potential cloning when 3+ distinct sources have scanned the same QR.
    cloningSuspected = uniqueIPCount >= 3;
  }

  const now = new Date();
  const validFrom = new Date(payload.valid_from);
  const validUntil = new Date(payload.valid_until);

  const baseInfo = {
    document_hash: payload.document_hash,
    file_name: payload.file_name,
    file_size: payload.file_size,
    issuer_id: payload.issuer_id,
    issued_at: payload.created_at,
    valid_from: payload.valid_from,
    valid_until: payload.valid_until,
    metadata: payload.metadata,
    public_key_hex: Buffer.from(
      payload.public_key || keyRow.public_key,
      "base64",
    ).toString("hex"),
    scan_count: scanCount,
    unique_ip_count: uniqueIPCount,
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

  if (!ecdsaVerify(keyRow.public_key, outerData, outerSig)) {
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
  if (!ecdsaVerify(keyRow.public_key, innerHash, innerSig)) {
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

  if (cloningSuspected) {
    return ok<VerificationResult>({
      status: "cloned",
      message:
        `QR code accepted but cloning is suspected — scanned from ${uniqueIPCount} unique sources. This QR may have been duplicated.`,
      ...baseInfo,
    });
  }

  return ok<VerificationResult>({
    status: "authentic",
    message: "Document is verified and authentic",
    ...baseInfo,
  });
}
