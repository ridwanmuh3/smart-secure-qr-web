/**
 * Deterministic local stand-in for tlock-js so tests don't hit the public
 * Drand network. Encrypt wraps { unlockAtMs, data }; decrypt throws until
 * the wall clock passes unlockAtMs, mirroring the real "round not published
 * yet" failure mode the verifier relies on for not_yet_valid.
 */

interface FakeTlockEnvelope {
  unlockAtMs: number;
  dataBase64: string;
}

export async function fakeTlockEncrypt(
  data: Buffer,
  unlockTime: Date,
): Promise<{ ciphertext: string; round: number }> {
  const envelope: FakeTlockEnvelope = {
    unlockAtMs: unlockTime.getTime(),
    dataBase64: data.toString("base64"),
  };
  return {
    ciphertext: JSON.stringify(envelope),
    round: Math.floor(unlockTime.getTime() / 1000),
  };
}

export async function fakeTlockDecrypt(ciphertext: string): Promise<Buffer> {
  const envelope: FakeTlockEnvelope = JSON.parse(ciphertext);
  if (Date.now() < envelope.unlockAtMs) {
    throw new Error("tlock: round not yet published");
  }
  return Buffer.from(envelope.dataBase64, "base64");
}
