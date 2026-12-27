import type { Database } from "~~/server/utils/db";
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
export async function listKeys(db: Database) {
  try {
    const rows = await db.listKeyPairs(SHARED_WORKSPACE_ID);
    return ok(
      rows.map((k) => ({
        id: k.id,
        name: k.name,
        fingerprint: k.fingerprint,
        is_default: k.is_default,
        has_private_key: !!k.private_key,
        created_at: k.created_at,
        revoked_at: k.revoked_at || null,
      })),
    );
  } catch (error: any) {
    return fail(error.message);
  }
}

/** Generate a new P-256 key pair, rotate out the previous active key, and store it. */
export async function createKey(db: Database, name: string) {
  const keys = await generateKeyPair();
  const fingerprint = computeFingerprint(keys.publicKeyB64);

  try {
    const data = await db.createKeyWithRotation({
      name,
      public_key: keys.publicKeyB64,
      private_key: keys.privateKeyB64,
      fingerprint,
      owner_id: SHARED_WORKSPACE_ID,
      rotated_at: new Date().toISOString(),
    });

    return ok({ ...data, has_private_key: true });
  } catch (error: any) {
    return fail(error.message);
  }
}

export interface ImportKeyInput {
  name: string;
  keyType: string;
  pem: string;
}

/** Import a public or private PEM key, rotate out the previous active key, and store it. */
export async function importKey(db: Database, input: ImportKeyInput) {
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

  try {
    const data = await db.createKeyWithRotation({
      name,
      public_key: publicKeyB64,
      private_key: privateKeyB64,
      fingerprint,
      owner_id: SHARED_WORKSPACE_ID,
      rotated_at: new Date().toISOString(),
    });

    return ok({ ...data, has_private_key: !!privateKeyB64 });
  } catch (error: any) {
    return fail(error.message);
  }
}

/** Revoke an active key, or permanently remove an already-revoked key. */
export async function removeKey(db: Database, id: string, permanent: boolean) {
  let key: { id: string; revoked_at: string | null } | null;
  try {
    key = await db.findKeyForRemove(id, SHARED_WORKSPACE_ID);
  } catch (error: any) {
    return failDatabase(error, "find managed key");
  }
  if (!key) return fail("Key not found", 404);

  if (permanent) {
    if (!key.revoked_at) {
      return fail("Only revoked keys can be removed permanently", 409);
    }

    let removedKey: { id: string } | null;
    try {
      removedKey = await db.deleteRevokedKey(id, SHARED_WORKSPACE_ID);
    } catch (error: any) {
      if (error?.code === "23503") {
        return fail(
          "Database schema is outdated for removing keys. Apply db/schema.sql.",
          503,
        );
      }
      return failDatabase(error, "remove revoked key");
    }
    if (!removedKey) return fail("Revoked key not found", 404);

    return ok({ removed: true });
  }

  if (key.revoked_at) return fail("Key is already revoked", 409);

  let revokedKey: { id: string } | null;
  try {
    revokedKey = await db.revokeKey(id, SHARED_WORKSPACE_ID, new Date().toISOString());
  } catch (error: any) {
    return failDatabase(error, "revoke key");
  }
  if (!revokedKey) return fail("Active key not found", 404);

  return ok({ revoked: true });
}

/** Mark one active owned key as default for issuer workflows. */
export async function setDefaultKey(db: Database, id: string) {
  try {
    await db.setDefaultKey(id, SHARED_WORKSPACE_ID);
  } catch (error: any) {
    return fail(error.message);
  }

  return ok({ updated: true });
}

/** Export a shared workspace public key as PEM. */
export async function exportPublicKeyPEM(db: Database, id: string) {
  let data: { public_key: string; name: string } | null;
  try {
    data = await db.findPublicKeyForExport(id, SHARED_WORKSPACE_ID);
  } catch {
    data = null;
  }

  if (!data) return fail("Key not found", 404);

  return { pem: publicKeyToPEM(data.public_key), name: data.name };
}

/** Export a shared workspace private key when secret material exists. */
export async function exportPrivateKeyPEM(db: Database, id: string) {
  let data: { private_key: string | null; name: string } | null;
  try {
    data = await db.findPrivateKeyForExport(id, SHARED_WORKSPACE_ID);
  } catch {
    data = null;
  }

  if (!data) return fail("Key not found", 404);
  if (!data.private_key) return fail("No private key available", 404);

  return { pem: privateKeyToPEM(data.private_key), name: data.name };
}
