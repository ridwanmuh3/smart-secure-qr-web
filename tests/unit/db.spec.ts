import { describe, it, expect, beforeEach, afterEach } from "vitest";
import {
  resolveDatabaseUrl,
  getDatabase,
  resetDatabase,
} from "../../server/utils/db.js";

describe("database: Neon configuration", () => {
  it("prefers DATABASE_URL and falls back to DATABASE_URL_UNPOOLED", () => {
    expect(
      resolveDatabaseUrl({
        DATABASE_URL: "postgres://pooled.example/db",
        DATABASE_URL_UNPOOLED: "postgres://direct.example/db",
      }),
    ).toBe("postgres://pooled.example/db");

    expect(
      resolveDatabaseUrl({
        NETLIFY_DATABASE_URL: "postgres://netlify-pooled.example/db",
      }),
    ).toBe("postgres://netlify-pooled.example/db");

    expect(
      resolveDatabaseUrl({
        DATABASE_URL_UNPOOLED: "postgres://direct.example/db",
      }),
    ).toBe("postgres://direct.example/db");

    expect(
      resolveDatabaseUrl({
        NETLIFY_DATABASE_URL_UNPOOLED: "postgres://netlify-direct.example/db",
      }),
    ).toBe("postgres://netlify-direct.example/db");
  });

  it("returns empty string when no database URL is configured", () => {
    expect(resolveDatabaseUrl({})).toBe("");
  });
});

describe("database: getDatabase", () => {
  const originalUrl = process.env.DATABASE_URL;
  const originalUnpooled = process.env.DATABASE_URL_UNPOOLED;

  beforeEach(() => {
    resetDatabase();
    delete process.env.DATABASE_URL;
    delete process.env.DATABASE_URL_UNPOOLED;
  });

  afterEach(() => {
    resetDatabase();
    if (originalUrl === undefined) delete process.env.DATABASE_URL;
    else process.env.DATABASE_URL = originalUrl;
    if (originalUnpooled === undefined) delete process.env.DATABASE_URL_UNPOOLED;
    else process.env.DATABASE_URL_UNPOOLED = originalUnpooled;
  });

  it("throws a sanitized 503 error when DATABASE_URL is missing", () => {
    let caught: any;
    try {
      getDatabase();
    } catch (e) {
      caught = e;
    }
    expect(caught?.statusCode).toBe(503);
    expect(String(caught?.statusMessage)).not.toMatch(/DATABASE_URL|neon/i);
  });

  it("caches the client and rebuilds it after resetDatabase()", () => {
    process.env.DATABASE_URL = "postgres://example:pass@ep-example-pooler.us-east-2.aws.neon.tech/neondb?sslmode=require";
    const a = getDatabase();
    const b = getDatabase();
    expect(a).toBe(b);

    resetDatabase();
    const c = getDatabase();
    expect(c).not.toBe(a);
  });
});
