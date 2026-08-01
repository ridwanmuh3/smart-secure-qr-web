import { describe, it, expect } from "vitest";
import { setup, $fetch } from "@nuxt/test-utils/e2e";

/**
 * Real HTTP surface via an actual Nitro server (not a mocked module graph).
 * Scoped to validation that runs before any Supabase call, so these pass
 * with no database configured — deeper DB-dependent behavior is covered by
 * the service-level specs in tests/integration/ against a fake client.
 */
describe("http: request validation (pre-database)", async () => {
  await setup({ server: true });

  it("POST /api/issuer/generate rejects a missing key_pair_id", async () => {
    const formData = new FormData();
    formData.append("valid_from", new Date().toISOString());
    formData.append("valid_until", new Date(Date.now() + 3_600_000).toISOString());
    formData.append("file", new Blob([Buffer.from("%PDF-1.4")]), "doc.pdf");

    await expect(
      $fetch("/api/issuer/generate", { method: "POST", body: formData }),
    ).rejects.toMatchObject({ statusCode: 400 });
  });

  it("POST /api/issuer/generate rejects a malformed key_pair_id", async () => {
    const formData = new FormData();
    formData.append("key_pair_id", "not-a-uuid");
    formData.append("valid_from", new Date().toISOString());
    formData.append("valid_until", new Date(Date.now() + 3_600_000).toISOString());
    formData.append("file", new Blob([Buffer.from("%PDF-1.4")]), "doc.pdf");

    await expect(
      $fetch("/api/issuer/generate", { method: "POST", body: formData }),
    ).rejects.toMatchObject({ statusCode: 422 });
  });

  it("POST /api/issuer/generate rejects an oversized upload", async () => {
    const formData = new FormData();
    formData.append("key_pair_id", "00000000-0000-0000-0000-000000000001");
    formData.append("valid_from", new Date().toISOString());
    formData.append("valid_until", new Date(Date.now() + 3_600_000).toISOString());
    const oversized = Buffer.alloc(5 * 1024 * 1024, 1); // over the 4 MB cap
    formData.append("file", new Blob([oversized]), "big.pdf");

    await expect(
      $fetch("/api/issuer/generate", { method: "POST", body: formData }),
    ).rejects.toMatchObject({ statusCode: 413 });
  });

  it("POST /api/issuer/generate rejects valid_until before valid_from", async () => {
    const formData = new FormData();
    formData.append("key_pair_id", "00000000-0000-0000-0000-000000000001");
    const now = new Date();
    formData.append("valid_from", now.toISOString());
    formData.append("valid_until", new Date(now.getTime() - 60_000).toISOString());
    formData.append("file", new Blob([Buffer.from("%PDF-1.4")]), "doc.pdf");

    await expect(
      $fetch("/api/issuer/generate", { method: "POST", body: formData }),
    ).rejects.toMatchObject({ statusCode: 422 });
  });

  it("POST /api/issuer/generate rejects a validity window over one year", async () => {
    const formData = new FormData();
    formData.append("key_pair_id", "00000000-0000-0000-0000-000000000001");
    const now = new Date();
    formData.append("valid_from", now.toISOString());
    formData.append(
      "valid_until",
      new Date(now.getTime() + 1000 * 60 * 60 * 24 * 400).toISOString(),
    );
    formData.append("file", new Blob([Buffer.from("%PDF-1.4")]), "doc.pdf");

    await expect(
      $fetch("/api/issuer/generate", { method: "POST", body: formData }),
    ).rejects.toMatchObject({ statusCode: 422 });
  });

  it("POST /api/issuer/generate rejects an invalid signer email", async () => {
    const formData = new FormData();
    formData.append("key_pair_id", "00000000-0000-0000-0000-000000000001");
    formData.append("valid_from", new Date().toISOString());
    formData.append("valid_until", new Date(Date.now() + 3_600_000).toISOString());
    formData.append("signer_email", "not-an-email");
    formData.append("file", new Blob([Buffer.from("%PDF-1.4")]), "doc.pdf");

    await expect(
      $fetch("/api/issuer/generate", { method: "POST", body: formData }),
    ).rejects.toMatchObject({ statusCode: 422 });
  });

  it("POST /api/verifier/verify rejects a non-UUID secure_id", async () => {
    await expect(
      $fetch("/api/verifier/verify", { method: "POST", body: { secure_id: "not-a-uuid" } }),
    ).rejects.toMatchObject({ statusCode: 400 });
  });

  it("POST /api/verifier/verify-document rejects a non-PDF file", async () => {
    const formData = new FormData();
    formData.append("file", new Blob([Buffer.from("hello")]), "notes.txt");

    await expect(
      $fetch("/api/verifier/verify-document", { method: "POST", body: formData }),
    ).rejects.toMatchObject({ statusCode: 422 });
  });

  it("GET /r/:id rejects a malformed id", async () => {
    await expect($fetch("/r/not-a-uuid")).rejects.toMatchObject({ statusCode: 400 });
  });
});
