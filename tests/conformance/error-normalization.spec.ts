import { describe, it, expect } from "vitest";
import {
  containsSensitiveErrorDetail,
  getSafeClientError,
} from "../../shared/utils/error-message.js";
import { fail } from "../../server/utils/response.js";
import { classifyDatabaseError } from "../../server/utils/database.js";
import { FakeDatabase } from "../fakes/database";
import { listKeys } from "../../server/services/keys";

describe("conformance: error message normalization (no internal exposure / CWE-209)", () => {
  const sensitiveSamples = [
    'relation "users" does not exist',
    'null value in column "password_hash" violates not-null constraint',
    "password authentication failed for user neondb_owner",
    "Missing DATABASE_URL (run neon deploy)",
    "Apply db/schema.sql on Neon",
    "ECONNREFUSED 10.0.0.12:5432",
    "postgres://admin:secret@ep-xyz.neon.tech/neondb",
    "Error at Object.query (/app/server/utils/db.ts:45:12)",
    '[GET] "/api/keys": 500 Internal Server Error',
    "syntax error at or near SELECT",
  ];

  it("detects sensitive infrastructure, SQL, path, and stack details", () => {
    for (const sample of sensitiveSamples) {
      expect(containsSensitiveErrorDetail(sample), `must flag: ${sample}`).toBe(true);
    }

    expect(containsSensitiveErrorDetail("Invalid email or password")).toBe(false);
    expect(containsSensitiveErrorDetail("File too large (max 4 MB)")).toBe(false);
    expect(containsSensitiveErrorDetail("Key name is required")).toBe(false);
  });

  it("fail() strips sensitive details even if accidentally passed raw internal messages", () => {
    for (const sample of sensitiveSamples) {
      let caught: any;
      try {
        fail(sample, 500);
      } catch (e) {
        caught = e;
      }
      expect(caught.statusCode).toBe(500);
      expect(containsSensitiveErrorDetail(caught.statusMessage)).toBe(false);
      expect(caught.statusMessage).toBe("An unexpected error occurred. Please try again.");
    }
  });

  it("classifyDatabaseError never leaks SQL, Neon, DATABASE_URL, or schema paths", () => {
    const dbErrors = [
      { code: "42P01", message: 'relation "users" does not exist' },
      { code: "28P01", message: "password authentication failed for neondb_owner" },
      { code: "ECONNREFUSED", message: "connect ECONNREFUSED 10.0.0.1:5432" },
      { code: "23502", message: 'null value in column "public_key" violates not-null constraint' },
      { code: "42501", message: "permission denied for table key_pairs" },
      { code: "XX000", message: "internal postgres crash at /usr/lib/pg" },
    ];

    for (const err of dbErrors) {
      const classified = classifyDatabaseError(err, "load keys");
      expect(containsSensitiveErrorDetail(classified.message), classified.message).toBe(false);
      expect(classified.message).not.toMatch(/42P01|28P01|23502|42501|XX000/i);
    }
  });

  it("service DB failures never expose raw DB error text to callers", async () => {
    const db = new FakeDatabase();
    db.forceNextError("key_pairs", "select", {
      code: "42P01",
      message: 'relation "key_pairs" does not exist in neon database',
    });

    let caught: any;
    try {
      await listKeys(db.asClient());
    } catch (e) {
      caught = e;
    }
    expect(caught.statusCode).toBe(503);
    expect(containsSensitiveErrorDetail(caught.statusMessage)).toBe(false);
  });

  it("getSafeClientError preserves clean validation messages and masks raw/ofetch/5xx errors", () => {
    const fallback = "Something went wrong. Please try again.";

    // Clean 4xx validation message preserved
    expect(
      getSafeClientError(
        { statusCode: 422, data: { statusMessage: "Password must be at least 8 characters" } },
        fallback,
      ),
    ).toBe("Password must be at least 8 characters");

    // Raw ofetch / SQL / stack / generic 500 strings fall back cleanly
    expect(
      getSafeClientError({ message: '[GET] "/api/keys": 500 Internal Server Error' }, fallback),
    ).toBe(fallback);
    expect(
      getSafeClientError({ data: { message: 'relation "users" does not exist' } }, fallback),
    ).toBe(fallback);
    expect(
      getSafeClientError({ statusCode: 500, statusMessage: "Internal Server Error" }, fallback),
    ).toBe(fallback);
  });
});
