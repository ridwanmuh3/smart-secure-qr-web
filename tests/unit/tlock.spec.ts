import { describe, it, expect } from "vitest";
import { randomUUID } from "node:crypto";
import { tlockEncrypt, tlockDecrypt } from "../../server/utils/tlock.js";

// Hits the public Drand network. Skipped by default — enable with TLOCK_ONLINE=1.
// Encrypt/decrypt roundtrip takes ~35s (waits for round to pass).
describe.skipIf(process.env.TLOCK_ONLINE !== "1")(
  "tlock: encrypt + decrypt roundtrip (network)",
  () => {
    it("ciphertext decrypts back to plaintext after unlock time passes", async () => {
      const msg = Buffer.from("tlock-roundtrip-" + randomUUID());
      const unlock = new Date(Date.now() + 5_000);
      const { ciphertext, round } = await tlockEncrypt(msg, unlock);
      expect(typeof ciphertext === "string" && ciphertext.length > 0).toBeTruthy();
      expect(round > 0).toBeTruthy();

      // Wait for the Drand round to pass (+buffer for network jitter).
      await new Promise((r) => setTimeout(r, 10_000));

      const plaintext = await tlockDecrypt(ciphertext);
      expect(plaintext.toString("utf-8")).toBe(msg.toString("utf-8"));
    });
  },
);
