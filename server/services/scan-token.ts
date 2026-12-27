import crypto from "node:crypto";
import { createError } from "h3";
import type { Database } from "~~/server/utils/db";
import { fingerprintScanSource } from "~~/server/utils/security";

export interface ScanTokenResult {
  /** False when secure_id has no matching qr_payloads row. */
  found: boolean;
  rawToken?: string;
}

/** Issue a one-time verification token for a scanned QR redirect. */
export async function issueScanToken(
  db: Database,
  secureId: string,
  sourceIP: string,
): Promise<ScanTokenResult> {
  if (!(await db.qrPayloadExists(secureId))) return { found: false };

  // Generate short-lived one-time token per scan attempt.
  const rawToken = crypto.randomBytes(24).toString("base64url");
  const tokenHash = crypto.createHash("sha256").update(rawToken).digest("hex");
  const parsedTtl = Number(process.env.NUXT_VERIFY_TOKEN_TTL_SEC ?? 90);
  const ttlSeconds = Number.isFinite(parsedTtl)
    ? Math.min(3600, Math.max(parsedTtl, 10))
    : 90;
  const expiresAt = new Date(Date.now() + ttlSeconds * 1000).toISOString();
  const sourceFingerprint = fingerprintScanSource(secureId, sourceIP);

  try {
    await db.insertVerificationToken({
      secure_id: secureId,
      token_hash: tokenHash,
      expires_at: expiresAt,
      source_fingerprint: sourceFingerprint,
    });
  } catch {
    throw createError({
      statusCode: 500,
      statusMessage: "Failed to create verification token",
    });
  }

  return { found: true, rawToken };
}
