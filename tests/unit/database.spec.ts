import { describe, it, expect, vi } from "vitest";
import { classifyDatabaseError, failDatabase } from "../../server/utils/database.js";

describe("database: error classification", () => {
  it("reports missing migration as service unavailable", () => {
    expect(
      classifyDatabaseError(
        {
          code: "PGRST204",
          message:
            "Could not find the 'public_key' column of 'qr_payloads' in the schema cache",
        },
        "create document",
      ),
    ).toEqual({
      statusCode: 503,
      message:
        "Database schema is outdated for create document. Apply Supabase migrations 001-009 in order.",
    });
  });

  it("reports RLS failure as server credential error", () => {
    expect(
      classifyDatabaseError(
        {
          code: "42501",
          message:
            "new row violates row-level security policy for table qr_payloads",
        },
        "create document",
      ),
    ).toEqual({
      statusCode: 503,
      message:
        "Supabase server credential lacks service-role access for create document.",
    });
  });

  it("keeps unknown database failures out of 400 responses", () => {
    expect(
      classifyDatabaseError(
        { code: "XX000", message: "unexpected database failure" },
        "create document",
      ),
    ).toEqual({
      statusCode: 500,
      message:
        "Database operation failed while trying to create document (code XX000).",
    });
  });

  it("reports not-null failures as incomplete migration state", () => {
    expect(
      classifyDatabaseError(
        {
          code: "23502",
          message:
            'null value in column "public_key" violates not-null constraint',
        },
        "create document",
      ),
    ).toEqual({
      statusCode: 503,
      message:
        "Database schema or existing data is inconsistent for create document. Apply Supabase migrations 001-009 in order and verify migration 009 completed.",
    });
  });

  it("reports invalid Supabase credential as service unavailable", () => {
    expect(
      classifyDatabaseError(
        {
          code: "PGRST301",
          message: "No suitable key or wrong key type",
        },
        "create document",
      ),
    ).toEqual({
      statusCode: 503,
      message:
        "Supabase server credential is invalid for create document. Configure a secret or service-role key.",
    });
  });

  it("reports Supabase network failures as service unavailable", () => {
    expect(
      classifyDatabaseError(
        { message: "TypeError: fetch failed" },
        "create document",
      ),
    ).toEqual({
      statusCode: 503,
      message: "Supabase is unreachable while trying to create document.",
    });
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
          { code: "42501", message: "row-level security violation", details: "d", hint: "h" },
          "create document",
        );
      } catch (e) {
        caught = e;
      }

      expect(caught.statusCode).toBe(503);
      expect(caught.statusMessage).toBe(
        "Supabase server credential lacks service-role access for create document.",
      );
      expect(logSpy).toHaveBeenCalledWith(
        "Database error during create document:",
        expect.objectContaining({ code: "42501", details: "d", hint: "h" }),
      );
    } finally {
      logSpy.mockRestore();
    }
  });
});
