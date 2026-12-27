import { describe, it, expect, vi } from "vitest";
import { classifyDatabaseError, failDatabase } from "../../server/utils/database.js";

describe("database: error classification", () => {
  it("reports missing migration as service unavailable without exposing schema paths", () => {
    const res = classifyDatabaseError(
      {
        code: "42P01",
        message: 'relation "qr_payloads" does not exist',
      },
      "create document",
    );
    expect(res.statusCode).toBe(503);
    expect(res.message).not.toMatch(/schema\.sql|qr_payloads|42P01|neon/i);
  });

  it("reports permission failures as service unavailable without exposing DB roles", () => {
    const res = classifyDatabaseError(
      {
        code: "42501",
        message: "permission denied for table qr_payloads",
      },
      "create document",
    );
    expect(res.statusCode).toBe(503);
    expect(res.message).not.toMatch(/role|permission denied|qr_payloads|neon|42501/i);
  });

  it("keeps unknown database failures out of 400 responses and hides SQLSTATE codes", () => {
    const res = classifyDatabaseError(
      { code: "XX000", message: "unexpected database failure" },
      "create document",
    );
    expect(res.statusCode).toBe(500);
    expect(res.message).not.toContain("XX000");
  });

  it("reports not-null failures as service unavailable without exposing column names", () => {
    const res = classifyDatabaseError(
      {
        code: "23502",
        message:
          'null value in column "public_key" violates not-null constraint',
      },
      "create document",
    );
    expect(res.statusCode).toBe(503);
    expect(res.message).not.toMatch(/public_key|schema\.sql|23502/i);
  });

  it("reports invalid credentials as service unavailable without exposing DATABASE_URL", () => {
    const res = classifyDatabaseError(
      {
        code: "28P01",
        message: "password authentication failed for user 'neondb_owner'",
      },
      "create document",
    );
    expect(res.statusCode).toBe(503);
    expect(res.message).not.toMatch(/DATABASE_URL|neondb_owner|neon|password/i);
  });

  it("reports network failures as service unavailable without exposing provider names", () => {
    const res = classifyDatabaseError(
      { message: "TypeError: fetch failed" },
      "create document",
    );
    expect(res.statusCode).toBe(503);
    expect(res.message).not.toMatch(/neon|fetch failed/i);
  });

  it("reports referenced-record failures as conflict", () => {
    expect(
      classifyDatabaseError(
        { code: "23503", message: "insert or update violates foreign key" },
        "create document",
      ),
    ).toEqual({
      statusCode: 409,
      message: "Referenced record is unavailable for create document.",
    });
  });

  it("reports uniqueness violations as conflict", () => {
    expect(
      classifyDatabaseError(
        { code: "23505", message: "duplicate key value" },
        "create document",
      ),
    ).toEqual({
      statusCode: 409,
      message: "Record already exists for create document.",
    });
  });

  it("reports oversized values as unprocessable", () => {
    expect(
      classifyDatabaseError(
        { code: "22001", message: "value too long for type character varying" },
        "create document",
      ),
    ).toEqual({
      statusCode: 422,
      message: "Submitted value is too long for create document.",
    });
  });
});

describe("database: failDatabase", () => {
  it("logs the full error detail and throws the sanitized, classified failure", () => {
    const logSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    try {
      let caught: any;
      try {
        failDatabase(
          { code: "42501", message: "permission denied", details: "d", hint: "h" },
          "create document",
        );
      } catch (e) {
        caught = e;
      }

      expect(caught.statusCode).toBe(503);
      expect(caught.statusMessage).not.toMatch(/neon|permission denied|42501|DATABASE_URL/i);
      expect(logSpy).toHaveBeenCalledWith(
        "Database error during create document:",
        expect.objectContaining({ code: "42501", details: "d", hint: "h" }),
      );
    } finally {
      logSpy.mockRestore();
    }
  });
});
