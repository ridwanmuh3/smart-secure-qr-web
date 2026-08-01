import { describe, it, expect } from "vitest";
import { ok, fail, getClientIP } from "../../server/utils/response.js";

function fakeEvent(headers: Record<string, string>, remoteAddress: string) {
  return {
    node: { req: { headers, socket: { remoteAddress } } },
  } as any;
}

describe("response: ok/fail", () => {
  it("ok wraps data in the success envelope", () => {
    expect(ok({ a: 1 })).toEqual({ success: true, data: { a: 1 } });
  });

  it("fail throws an H3 error with the given status and message", () => {
    let caught: any;
    try {
      fail("boom", 422);
    } catch (e) {
      caught = e;
    }
    expect(caught.statusCode).toBe(422);
    expect(caught.statusMessage).toBe("boom");
  });

  it("fail defaults to statusCode 400", () => {
    let caught: any;
    try {
      fail("bad request");
    } catch (e) {
      caught = e;
    }
    expect(caught.statusCode).toBe(400);
  });
});

describe("response: getClientIP (trusted proxy disabled, the default)", () => {
  it("ignores proxy headers and returns the socket address", () => {
    const event = fakeEvent({ "x-forwarded-for": "9.9.9.9" }, "1.2.3.4");
    expect(getClientIP(event)).toBe("1.2.3.4");
  });

  it("returns empty string when no socket address is available", () => {
    const event = { node: { req: { headers: {}, socket: {} } } } as any;
    expect(getClientIP(event)).toBe("");
  });
});
