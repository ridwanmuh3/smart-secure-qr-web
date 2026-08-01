import type { SupabaseClient } from "@supabase/supabase-js";
import type { KeyPairRow } from "#shared/types";
import {
  generateKeyPair,
  computeFingerprint,
  importPublicKeyPEM,
  importPrivateKeyPEM,
  publicKeyToPEM,
  privateKeyToPEM,
} from "~~/server/utils/crypto";
import { failDatabase } from "~~/server/utils/database";
import { SHARED_WORKSPACE_ID } from "~~/server/utils/workspace";
import { ok, fail } from "~~/server/utils/response";

/** List shared workspace key metadata without exposing private key bytes. */
export async function listKeys(client: SupabaseClient) {
  const { data, error } = await client
    .from("key_pairs")
    .select("id, name, fingerprint, is_default, private_key, created_at, revoked_at")
    .eq("owner_id", SHARED_WORKSPACE_ID)
    .order("created_at", { ascending: false });

  if (error) return fail(error.message);

  return ok(
    (data as KeyPairRow[]).map((k) => ({
      id: k.id,
      name: k.name,
      fingerprint: k.fingerprint,
      is_default: k.is_default,
      has_private_key: !!k.private_key,
      created_at: k.created_at,
      revoked_at: k.revoked_at || null,
    })),
  );
}

/** Revoke every active key in the shared workspace so exactly one stays active. */
async function rotateActiveKey(client: SupabaseClient) {
  await client
    .from("key_pairs")
    .update({
      revoked_at: new Date().toISOString(),
      is_default: false,
      revoked_reason: "rotated",
    })
    .eq("owner_id", SHARED_WORKSPACE_ID)
    .is("revoked_at", null);
}

/** Generate a new P-256 key pair, rotate out the previous active key, and store it. */
export async function createKey(client: SupabaseClient, name: string) {
  const keys = await generateKeyPair();
  const fingerprint = computeFingerprint(keys.publicKeyB64);

  await rotateActiveKey(client);

  const { data, error } = await client
    .from("key_pairs")
    .insert({
      name,
      public_key: keys.publicKeyB64,
      private_key: keys.privateKeyB64,
      fingerprint,
      owner_id: SHARED_WORKSPACE_ID,
      is_default: true,
    })
    .select("id, name, fingerprint, is_default, created_at")
    .single();

  if (error) return fail(error.message);

  return ok({ ...data, has_private_key: true });
}

export interface ImportKeyInput {
  name: string;
  keyType: string;
  pem: string;
}

/** Import a public or private PEM key, rotate out the previous active key, and store it. */
export async function importKey(client: SupabaseClient, input: ImportKeyInput) {
  const { name, keyType, pem } = input;
  let publicKeyB64: string;
  let privateKeyB64: string | null = null;

  if (keyType === "private" || keyType === "secret") {
    const imported = importPrivateKeyPEM(pem);
    publicKeyB64 = imported.publicKeyB64;
    privateKeyB64 = imported.privateKeyB64;
  } else {
    const imported = importPublicKeyPEM(pem);
    publicKeyB64 = imported.publicKeyB64;
  }

  const fingerprint = computeFingerprint(publicKeyB64);

  await rotateActiveKey(client);

  const { data, error } = await client
    .from("key_pairs")
    .insert({
      name,
      public_key: publicKeyB64,
      private_key: privateKeyB64,
      fingerprint,
      owner_id: SHARED_WORKSPACE_ID,
      is_default: true,
    })
    .select("id, name, fingerprint, is_default, created_at")
    .single();

  if (error) return fail(error.message);

  return ok({ ...data, has_private_key: !!privateKeyB64 });
}

/** Revoke an active key, or permanently remove an already-revoked key. */
export async function removeKey(client: SupabaseClient, id: string, permanent: boolean) {
  const { data: key, error: lookupError } = await client
    .from("key_pairs")
    .select("id, revoked_at")
    .eq("id", id)
    .eq("owner_id", SHARED_WORKSPACE_ID)
    .maybeSingle();

  if (lookupError) return failDatabase(lookupError, "find managed key");
  if (!key) return fail("Key not found", 404);

  if (permanent) {
    if (!key.revoked_at) {
      return fail("Only revoked keys can be removed permanently", 409);
    }

    const { data: removedKey, error: removeError } = await client
      .from("key_pairs")
      .delete()
      .eq("id", id)
      .eq("owner_id", SHARED_WORKSPACE_ID)
      .not("revoked_at", "is", null)
      .select("id")
      .maybeSingle();

    if (removeError?.code === "23503") {
      return fail(
        "Database schema is outdated for removing keys. Apply Supabase migration 009.",
        503,
      );
    }
    if (removeError) return failDatabase(removeError, "remove revoked key");
    if (!removedKey) return fail("Revoked key not found", 404);

    return ok({ removed: true });
  }

  if (key.revoked_at) return fail("Key is already revoked", 409);

  const { data: revokedKey, error: revokeError } = await client
    .from("key_pairs")
    .update({
      revoked_at: new Date().toISOString(),
      is_default: false,
      revoked_reason: "revoked",
    })
    .eq("id", id)
    .eq("owner_id", SHARED_WORKSPACE_ID)
    .is("revoked_at", null)
    .select("id")
    .maybeSingle();

  if (revokeError) return failDatabase(revokeError, "revoke key");
  if (!revokedKey) return fail("Active key not found", 404);

  return ok({ revoked: true });
}

/** Mark one active owned key as default for issuer workflows. */
export async function setDefaultKey(client: SupabaseClient, id: string) {
  // Clear all defaults
  await client
    .from("key_pairs")
    .update({ is_default: false })
    .eq("owner_id", SHARED_WORKSPACE_ID)
    .is("revoked_at", null);

  // Set the new default
  const { error } = await client
    .from("key_pairs")
    .update({ is_default: true })
    .eq("id", id)
    .eq("owner_id", SHARED_WORKSPACE_ID)
    .is("revoked_at", null);
  if (error) return fail(error.message);

  return ok({ updated: true });
}

/** Export a shared workspace public key as PEM. */
export async function exportPublicKeyPEM(client: SupabaseClient, id: string) {
  const { data, error } = await client
    .from("key_pairs")
    .select("public_key, name")
    .eq("id", id)
    .eq("owner_id", SHARED_WORKSPACE_ID)
    .single();

  if (error || !data) return fail("Key not found", 404);

  return { pem: publicKeyToPEM(data.public_key), name: data.name as string };
}

/** Export a shared workspace private key when secret material exists. */
export async function exportPrivateKeyPEM(client: SupabaseClient, id: string) {
  const { data, error } = await client
    .from("key_pairs")
    .select("private_key, name")
    .eq("id", id)
    .eq("owner_id", SHARED_WORKSPACE_ID)
    .single();

  if (error || !data) return fail("Key not found", 404);
  if (!data.private_key) return fail("No private key available", 404);

  return { pem: privateKeyToPEM(data.private_key), name: data.name as string };
}
