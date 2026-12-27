import { describe, it, expect, beforeEach } from "vitest";
import { FakeDatabase } from "../fakes/database";
import { generateKeyPair, importPrivateKeyPEM, publicKeyToPEM, privateKeyToPEM } from "../../server/utils/crypto.js";
import {
  listKeys,
  createKey,
  importKey,
  removeKey,
  setDefaultKey,
  exportPublicKeyPEM,
  exportPrivateKeyPEM,
} from "../../server/services/keys";

describe("keys service", () => {
  let db: FakeDatabase;

  beforeEach(() => {
    db = new FakeDatabase();
  });

  it("createKey rotates out the previous active key", async () => {
    const first = await createKey(db.asClient(), "key-one");
    expect(first.data.has_private_key).toBe(true);

    const second = await createKey(db.asClient(), "key-two");
    expect(second.data.is_default).toBe(true);

    const rows = db.rows("key_pairs");
    const firstRow = rows.find((r) => r.id === first.data.id)!;
    expect(firstRow.revoked_at).not.toBe(null);
    expect(firstRow.is_default).toBe(false);
    expect(firstRow.revoked_reason).toBe("rotated");

    const secondRow = rows.find((r) => r.id === second.data.id)!;
    expect(secondRow.revoked_at).toBe(null);
  });

  it("listKeys hides private key material but reports has_private_key", async () => {
    await createKey(db.asClient(), "key-one");
    const list = await listKeys(db.asClient());
    expect(list.data).toHaveLength(1);
    expect(list.data[0]!.has_private_key).toBe(true);
    expect((list.data[0] as any).private_key).toBeUndefined();
  });

  it("importKey with a public-only PEM sets has_private_key false", async () => {
    const kp = await generateKeyPair();
    const pem = publicKeyToPEM(kp.publicKeyB64);

    const result = await importKey(db.asClient(), { name: "imported-pub", keyType: "public", pem });
    expect(result.data.has_private_key).toBe(false);
    expect(db.rows("key_pairs")[0]!.private_key).toBe(null);
  });

  it("importKey with a private PEM derives the matching public key", async () => {
    const kp = await generateKeyPair();
    const pem = privateKeyToPEM(kp.privateKeyB64);

    const result = await importKey(db.asClient(), { name: "imported-priv", keyType: "private", pem });
    expect(result.data.has_private_key).toBe(true);

    const row = db.rows("key_pairs")[0]!;
    expect(row.public_key).toBe(kp.publicKeyB64);
    // Confirm importPrivateKeyPEM (already unit-tested) agrees independently.
    expect(importPrivateKeyPEM(pem).publicKeyB64).toBe(kp.publicKeyB64);
  });

  it("removeKey revokes an active key, then rejects revoking it twice", async () => {
    const created = await createKey(db.asClient(), "key-one");
    const id = created.data.id;

    const revoked = await removeKey(db.asClient(), id, false);
    expect((revoked.data as { revoked: boolean }).revoked).toBe(true);

    await expect(removeKey(db.asClient(), id, false)).rejects.toMatchObject({ statusCode: 409 });
  });

  it("removeKey rejects a permanent delete of a non-revoked key", async () => {
    const created = await createKey(db.asClient(), "key-one");
    await expect(removeKey(db.asClient(), created.data.id, true)).rejects.toMatchObject({
      statusCode: 409,
    });
  });

  it("removeKey permanently deletes an already-revoked key", async () => {
    const created = await createKey(db.asClient(), "key-one");
    await removeKey(db.asClient(), created.data.id, false);

    const removed = await removeKey(db.asClient(), created.data.id, true);
    expect((removed.data as { removed: boolean }).removed).toBe(true);
    expect(db.rows("key_pairs")).toHaveLength(0);
  });

  it("removeKey reports 404 for an unknown key id", async () => {
    await expect(removeKey(db.asClient(), "00000000-0000-0000-0000-000000000099", false)).rejects.toMatchObject({
      statusCode: 404,
    });
  });

  it("setDefaultKey makes exactly one key the default", async () => {
    const a = await createKey(db.asClient(), "key-a");
    const b = await createKey(db.asClient(), "key-b");
    // Manually un-revoke `a` to simulate two simultaneously-active keys for this test.
    db.rows("key_pairs").find((r) => r.id === a.data.id)!.revoked_at = null;

    await setDefaultKey(db.asClient(), a.data.id);

    const rows = db.rows("key_pairs");
    expect(rows.find((r) => r.id === a.data.id)!.is_default).toBe(true);
    expect(rows.find((r) => r.id === b.data.id)!.is_default).toBe(false);
  });

  it("exports public and private PEM that roundtrip to the same key material", async () => {
    const created = await createKey(db.asClient(), "key-one");
    const row = db.rows("key_pairs")[0]!;

    const pub = await exportPublicKeyPEM(db.asClient(), created.data.id);
    expect(pub.pem).toMatch(/BEGIN PUBLIC KEY/);
    expect(pub.name).toBe("key-one");

    const priv = await exportPrivateKeyPEM(db.asClient(), created.data.id);
    expect(priv.pem).toMatch(/BEGIN PRIVATE KEY/);
    expect(importPrivateKeyPEM(priv.pem).publicKeyB64).toBe(row.public_key);
  });

  it("exportPrivateKeyPEM reports 404 when no private key is stored", async () => {
    const kp = await generateKeyPair();
    const pem = publicKeyToPEM(kp.publicKeyB64);
    const imported = await importKey(db.asClient(), { name: "pub-only", keyType: "public", pem });

    await expect(exportPrivateKeyPEM(db.asClient(), imported.data.id)).rejects.toMatchObject({
      statusCode: 404,
    });
  });

  it("exportPublicKeyPEM reports 404 for an unknown key id", async () => {
    await expect(
      exportPublicKeyPEM(db.asClient(), "00000000-0000-0000-0000-000000000099"),
    ).rejects.toMatchObject({ statusCode: 404 });
  });

  it("propagates a sanitized database error from listKeys", async () => {
    db.forceNextError("key_pairs", "select");
    await expect(listKeys(db.asClient())).rejects.toMatchObject({ statusCode: 500 });
  });

  it("propagates a sanitized database error from createKey's insert", async () => {
    db.forceNextError("key_pairs", "insert");
    await expect(createKey(db.asClient(), "key-one")).rejects.toMatchObject({ statusCode: 500 });
  });

  it("propagates a sanitized database error from importKey's insert", async () => {
    const kp = await generateKeyPair();
    const pem = publicKeyToPEM(kp.publicKeyB64);
    db.forceNextError("key_pairs", "insert");
    await expect(
      importKey(db.asClient(), { name: "imported", keyType: "public", pem }),
    ).rejects.toMatchObject({ statusCode: 500 });
  });

  it("propagates a sanitized database error from setDefaultKey's update", async () => {
    const created = await createKey(db.asClient(), "key-one");
    db.forceNextError("key_pairs", "update"); // consumed by the "clear all defaults" update
    db.forceNextError("key_pairs", "update"); // consumed by the "set new default" update
    await expect(setDefaultKey(db.asClient(), created.data.id)).rejects.toMatchObject({
      statusCode: 500,
    });
  });

  it("propagates a lookup database error from removeKey", async () => {
    db.forceNextError("key_pairs", "select");
    await expect(removeKey(db.asClient(), "00000000-0000-0000-0000-000000000099", false)).rejects.toMatchObject({
      statusCode: 500,
    });
  });

  it("propagates a revoke database error from removeKey", async () => {
    const created = await createKey(db.asClient(), "key-one");
    db.forceNextError("key_pairs", "update");
    await expect(removeKey(db.asClient(), created.data.id, false)).rejects.toMatchObject({
      statusCode: 500,
    });
  });

  it("maps a foreign-key violation on permanent delete to a migration-required 503", async () => {
    const created = await createKey(db.asClient(), "key-one");
    await removeKey(db.asClient(), created.data.id, false);

    db.forceNextError("key_pairs", "delete", { code: "23503", message: "fk violation" });
    await expect(removeKey(db.asClient(), created.data.id, true)).rejects.toMatchObject({
      statusCode: 503,
    });
  });

  it("propagates a non-fk database error on permanent delete", async () => {
    const created = await createKey(db.asClient(), "key-one");
    await removeKey(db.asClient(), created.data.id, false);

    db.forceNextError("key_pairs", "delete");
    await expect(removeKey(db.asClient(), created.data.id, true)).rejects.toMatchObject({
      statusCode: 500,
    });
  });
});
