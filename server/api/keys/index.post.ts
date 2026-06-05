import { generateKeyPair, computeFingerprint } from "~~/server/utils/crypto";
import { requireUserId } from "~~/server/utils/auth";
import { getSupabaseClient } from "~~/server/utils/supabase";

/** Handle key creation by rotating active key and storing a new P-256 pair. */
export default defineEventHandler(async (event) => {
  const body = await readBody(event);
  const name = body?.name?.trim();
  if (!name) return fail("Key name is required");
  if (name.length > 80) return fail("Key name too long (max 80 chars)", 422);
  const userId = await requireUserId(event);

  const keys = await generateKeyPair();
  const fingerprint = computeFingerprint(keys.publicKeyB64);

  const client = await getSupabaseClient(event);

  // Allow one active key per user by revoking existing active key.
  await client
    .from("key_pairs")
    .update({
      revoked_at: new Date().toISOString(),
      is_default: false,
      revoked_reason: "rotated",
    })
    .eq("owner_id", userId)
    .is("revoked_at", null);

  const { data, error } = await client
    .from("key_pairs")
    .insert({
      name,
      public_key: keys.publicKeyB64,
      private_key: keys.privateKeyB64,
      fingerprint,
      owner_id: userId,
      is_default: true,
    })
    .select("id, name, fingerprint, is_default, created_at")
    .single();

  if (error) return fail(error.message);

  return ok({ ...data, has_private_key: true });
});
