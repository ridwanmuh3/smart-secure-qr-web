import { describe, it, expect } from "vitest";
import { setup, $fetch } from "@nuxt/test-utils/e2e";

/**
 * Real HTTP surface via an actual Nitro server (not a mocked module graph).
 * Verifies authentication boundary enforcement (401 on protected routes)
 * and pre-database input validation on public endpoints.
 */
describe("http: auth boundary & pre-database request validation", async () => {
  await setup({ server: true });

  it("blocks unauthenticated requests to protected issuer, keys, and scan-log endpoints with 401", async () => {
    const formData = new FormData();
    formData.append("key_pair_id", "00000000-0000-0000-0000-000000000001");
    formData.append("valid_from", new Date().toISOString());
    formData.append("valid_until", new Date(Date.now() + 3_600_000).toISOString());
    formData.append("file", new Blob([Buffer.from("%PDF-1.4")]), "doc.pdf");

    await expect(
      $fetch("/api/issuer/generate", { method: "POST", body: formData }),
    ).rejects.toMatchObject({ statusCode: 401 });

    await expect($fetch("/api/keys")).rejects.toMatchObject({ statusCode: 401 });
    await expect(
      $fetch("/api/keys", { method: "POST", body: { name: "unauth-key" } }),
    ).rejects.toMatchObject({ statusCode: 401 });
    await expect(
      $fetch("/api/keys/00000000-0000-0000-0000-000000000001/default", { method: "PUT" }),
    ).rejects.toMatchObject({ statusCode: 401 });
    await expect(
      $fetch("/api/keys/00000000-0000-0000-0000-000000000001/export/public"),
    ).rejects.toMatchObject({ statusCode: 401 });
    await expect(
      $fetch("/api/keys/00000000-0000-0000-0000-000000000001/export/private"),
    ).rejects.toMatchObject({ statusCode: 401 });
    await expect(
      $fetch("/api/verifier/scan-logs/00000000-0000-0000-0000-000000000001"),
    ).rejects.toMatchObject({ statusCode: 401 });
  });

  it("GET /api/auth/me returns null user and demo account info when unauthenticated", async () => {
    const res = await $fetch<any>("/api/auth/me");
    expect(res.success).toBe(true);
    expect(res.data.user).toBeNull();
    expect(res.data.demoAccount.email).toContain("@");
    expect(res.data.demoAccount.password.length).toBeGreaterThanOrEqual(8);
  });

  it("POST /api/auth/login and /api/auth/register reject malformed credentials with 422", async () => {
    await expect(
      $fetch("/api/auth/login", { method: "POST", body: { email: "bad-email", password: "short" } }),
    ).rejects.toMatchObject({ statusCode: 422 });

    await expect(
      $fetch("/api/auth/register", {
        method: "POST",
        body: { name: "", email: "user@example.edu", password: "Password!2026" },
      }),
    ).rejects.toMatchObject({ statusCode: 422 });
  });

  it("POST /api/verifier/verify rejects a non-UUID secure_id (public verifier remains open)", async () => {
    await expect(
      $fetch("/api/verifier/verify", { method: "POST", body: { secure_id: "not-a-uuid" } }),
    ).rejects.toMatchObject({ statusCode: 400 });
  });

  it("POST /api/verifier/verify-document rejects a non-PDF file (public verifier remains open)", async () => {
    const formData = new FormData();
    formData.append("file", new Blob([Buffer.from("hello")]), "notes.txt");

    await expect(
      $fetch("/api/verifier/verify-document", { method: "POST", body: formData }),
    ).rejects.toMatchObject({ statusCode: 422 });
  });

  it("GET /r/:id rejects a malformed id (public scan redirect remains open)", async () => {
    await expect($fetch("/r/not-a-uuid")).rejects.toMatchObject({ statusCode: 400 });
  });
});
