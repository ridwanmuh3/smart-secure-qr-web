import { describe, it, expect, afterEach } from "vitest";
import {
  resolveSupabaseConfig,
  getSupabaseClient,
  resetSupabaseClient,
} from "../../server/utils/supabase.js";

describe("supabase: server configuration", () => {
  it("accepts current secret key name", () => {
    expect(
      resolveSupabaseConfig({
        SUPABASE_URL: "https://example.supabase.co",
        SUPABASE_SECRET_KEY: "sb_secret_current-key",
      }),
    ).toEqual({
      url: "https://example.supabase.co",
      serviceKey: "sb_secret_current-key",
    });
  });

  it("accepts legacy service-role key name", () => {
    expect(
      resolveSupabaseConfig({
        SUPABASE_URL: "https://example.supabase.co",
        SUPABASE_SERVICE_ROLE_KEY: "service-role-key",
      }),
    ).toEqual({
      url: "https://example.supabase.co",
      serviceKey: "service-role-key",
    });
  });

  it("prefers current secret key during legacy key rotation", () => {
    expect(
      resolveSupabaseConfig({
        SUPABASE_URL: "https://example.supabase.co",
        SUPABASE_SECRET_KEY: "sb_secret_current-key",
        SUPABASE_SERVICE_KEY: "legacy-key",
        SUPABASE_SERVICE_ROLE_KEY: "standard-key",
      }),
    ).toEqual({
      url: "https://example.supabase.co",
      serviceKey: "sb_secret_current-key",
    });
  });

  it("returns empty strings when nothing is configured", () => {
    expect(resolveSupabaseConfig({})).toEqual({ url: "", serviceKey: "" });
  });
});

describe("supabase: getSupabaseClient", () => {
  const savedEnv = { ...process.env };

  afterEach(() => {
    process.env = { ...savedEnv };
    resetSupabaseClient();
  });

  it("throws a 503 when SUPABASE_URL/service key are missing", () => {
    delete process.env.SUPABASE_URL;
    delete process.env.NUXT_SUPABASE_URL;
    delete process.env.NUXT_PUBLIC_SUPABASE_URL;
    delete process.env.SUPABASE_SECRET_KEY;
    delete process.env.SUPABASE_SERVICE_ROLE_KEY;
    delete process.env.SUPABASE_SERVICE_KEY;
    delete process.env.NUXT_SUPABASE_SECRET_KEY;
    delete process.env.NUXT_SUPABASE_SERVICE_KEY;
    delete process.env.NUXT_SUPABASE_SERVICE_ROLE_KEY;
    resetSupabaseClient();

    expect(() => getSupabaseClient()).toThrow(/SUPABASE_URL/);
  });

  it("returns the same cached client across calls once configured", () => {
    process.env.SUPABASE_URL = "https://example.supabase.co";
    process.env.SUPABASE_SECRET_KEY = "sb_secret_test-key";
    resetSupabaseClient();

    const a = getSupabaseClient();
    const b = getSupabaseClient();
    expect(a).toBe(b);
  });

  it("rebuilds the client after resetSupabaseClient()", () => {
    process.env.SUPABASE_URL = "https://example.supabase.co";
    process.env.SUPABASE_SECRET_KEY = "sb_secret_test-key";
    resetSupabaseClient();

    const a = getSupabaseClient();
    resetSupabaseClient();
    const b = getSupabaseClient();
    expect(a).not.toBe(b);
  });
});
