import { describe, it, expect } from "vitest";
import { MAX_BINARY_UPLOAD_BYTES, MAX_BINARY_UPLOAD_LABEL } from "../../shared/constants/upload.js";

describe("shared constants: upload limits", () => {
  it("caps uploads at 4 MB and labels it accordingly", () => {
    expect(MAX_BINARY_UPLOAD_BYTES).toBe(4 * 1024 * 1024);
    expect(MAX_BINARY_UPLOAD_LABEL).toBe("4 MB");
  });
});
