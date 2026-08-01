import { describe, it, expect } from "vitest";
import { validateSignerProfile } from "../../shared/utils/signer-profile.js";

describe("signer profile: validation", () => {
  it("accepts blank and complete profiles", () => {
    expect(
      validateSignerProfile({ name: "", role: "", organization: "", email: "" }),
    ).toBe(null);
    expect(
      validateSignerProfile({
        name: "Jane Doe",
        role: "Department Head",
        organization: "Example University",
        email: "jane.doe@example.edu",
      }),
    ).toBe(null);
  });

  it("rejects invalid email", () => {
    expect(
      validateSignerProfile({
        name: "Jane Doe",
        role: "",
        organization: "",
        email: "invalid-email",
      }),
    ).toBe("signer_email is invalid");
  });

  it("rejects oversized name/role/organization/email fields", () => {
    expect(
      validateSignerProfile({ name: "x".repeat(161), role: "", organization: "", email: "" }),
    ).toBe("signer_name is too long (max 160 characters)");
    expect(
      validateSignerProfile({ name: "", role: "x".repeat(161), organization: "", email: "" }),
    ).toBe("signer_role is too long (max 160 characters)");
    expect(
      validateSignerProfile({ name: "", role: "", organization: "x".repeat(201), email: "" }),
    ).toBe("organization_name is too long (max 200 characters)");
    expect(
      validateSignerProfile({
        name: "",
        role: "",
        organization: "",
        email: `${"x".repeat(315)}@a.com`,
      }),
    ).toBe("signer_email is too long (max 320 characters)");
  });
});
