import crypto from "node:crypto";
import { createError } from "h3";
import type { SupabaseClient } from "@supabase/supabase-js";
import { fingerprintScanSource } from "~~/server/utils/security";

export interface ScanTokenResult {
  /** False when secure_id has no matching qr_payloads row. */
  found: boolean;
  rawToken?: string;
}

/** Issue a one-time verification token for a scanned QR redirect. */
export async function issueScanToken(
  client: SupabaseClient,
  secureId: string,
  sourceIP: string,
): Promise<ScanTokenResult> {
  const { data: payload } = await client
    .from("qr_payloads")
    .select("secure_id")
    .eq("secure_id", secureId)
    .maybeSingle();

  if (!payload) return { found: false };

  // Generate short-lived one-time token per scan attempt.
  const rawToken = crypto.randomBytes(24).toString("base64url");
  const tokenHash = crypto.createHash("sha256").update(rawToken).digest("hex");
  const ttlSeconds = Number(process.env.NUXT_VERIFY_TOKEN_TTL_SEC || 90);
  const expiresAt = new Date(Date.now() + Math.max(ttlSeconds, 10) * 1000).toISOString();
  const sourceFingerprint = fingerprintScanSource(secureId, sourceIP);

  const { error: tokenError } = await client.from("verification_tokens").insert({
    secure_id: secureId,
    token_hash: tokenHash,
    expires_at: expiresAt,
    source_ip: "",
    source_fingerprint: sourceFingerprint,
  });
  if (tokenError) {
    throw createError({
      statusCode: 500,
      statusMessage: "Failed to create verification token",
    });
  }

  return { found: true, rawToken };
}
