import { describe, it, expect, vi } from "vitest";
import { randomUUID } from "node:crypto";
import { FakeSupabaseDB } from "../fakes/supabase";
import { generateKeyPair } from "../../server/utils/crypto.js";

vi.mock("~~/server/utils/tlock", async () => {
  const fake = await import("../fakes/tlock");
  return {
    tlockEncrypt: fake.fakeTlockEncrypt,
    tlockDecrypt: fake.fakeTlockDecrypt,
  };
});

const { generateSignedDocument } = await import("../../server/services/issuer");

function baseInput(overrides: Partial<Parameters<typeof generateSignedDocument>[1]> = {}) {
  const now = new Date();
  return {
    keyPairId: randomUUID(),
    validFromDate: new Date(now.getTime() - 60_000),
    validUntilDate: new Date(now.getTime() + 3_600_000),
    metadata: "",
    signerName: "",
    signerRole: "",
    organizationName: "",
    signerEmail: "",
    qrPosition: "bottom-right",
    qrPage: 0,
    qrSize: 30,
    fileData: Buffer.from("plain text upload"),
    fileName: "notes.txt",
    baseUrl: "https://example.test",
    ...overrides,
  };
}

describe("issuer service: error paths", () => {
  it("propagates a database error while loading the signing key", async () => {
    const db = new FakeSupabaseDB();
    db.forceNextError("key_pairs", "select");
    await expect(
      generateSignedDocument(db.asClient(), baseInput({ keyPairId: randomUUID() })),
    ).rejects.toMatchObject({ statusCode: 500 });
  });

  it("reports 404 when the key pair does not exist", async () => {
    const db = new FakeSupabaseDB();
    await expect(
      generateSignedDocument(db.asClient(), baseInput({ keyPairId: randomUUID() })),
    ).rejects.toMatchObject({ statusCode: 404 });
  });

  it("reports 422 when the stored key pair has no private key", async () => {
    const keyPairId = randomUUID();
    const db = new FakeSupabaseDB();
    const kp = await generateKeyPair();
    db.seed("key_pairs", [
      {
        id: keyPairId,
        public_key: kp.publicKeyB64,
        private_key: null,
        fingerprint: "deadbeef",
        owner_id: "00000000-0000-0000-0000-000000000000",
        revoked_at: null,
      },
    ]);

    await expect(
      generateSignedDocument(db.asClient(), baseInput({ keyPairId })),
    ).rejects.toMatchObject({ statusCode: 422 });
  });

  it("reports 422 when embedding the QR into a corrupt PDF fails", async () => {
    const keyPairId = randomUUID();
    const db = new FakeSupabaseDB();
    const kp = await generateKeyPair();
    db.seed("key_pairs", [
      {
        id: keyPairId,
        public_key: kp.publicKeyB64,
        private_key: kp.privateKeyB64,
        fingerprint: "deadbeef",
        owner_id: "00000000-0000-0000-0000-000000000000",
        revoked_at: null,
      },
    ]);

    await expect(
      generateSignedDocument(
        db.asClient(),
        baseInput({
          keyPairId,
          fileData: Buffer.from("this is not a real PDF"),
          fileName: "broken.pdf",
        }),
      ),
    ).rejects.toMatchObject({ statusCode: 422 });
  });

  it("reports 422 when the stored private key is malformed and signing throws", async () => {
    const keyPairId = randomUUID();
    const db = new FakeSupabaseDB();
    const kp = await generateKeyPair();
    db.seed("key_pairs", [
      {
        id: keyPairId,
        public_key: kp.publicKeyB64,
        private_key: "not-a-valid-der-key",
        fingerprint: "deadbeef",
        owner_id: "00000000-0000-0000-0000-000000000000",
        revoked_at: null,
      },
    ]);

    await expect(
      generateSignedDocument(db.asClient(), baseInput({ keyPairId })),
    ).rejects.toMatchObject({ statusCode: 422 });
  });

  it("propagates a database error while storing the signed document", async () => {
    const keyPairId = randomUUID();
    const db = new FakeSupabaseDB();
    const kp = await generateKeyPair();
    db.seed("key_pairs", [
      {
        id: keyPairId,
        public_key: kp.publicKeyB64,
        private_key: kp.privateKeyB64,
        fingerprint: "deadbeef",
        owner_id: "00000000-0000-0000-0000-000000000000",
        revoked_at: null,
      },
    ]);
    db.forceNextError("qr_payloads", "insert");

    await expect(
      generateSignedDocument(db.asClient(), baseInput({ keyPairId })),
    ).rejects.toMatchObject({ statusCode: 500 });
  });
});
