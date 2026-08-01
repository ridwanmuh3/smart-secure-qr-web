import { describe, it, expect } from "vitest";
import { randomUUID } from "node:crypto";
import {
  generateQRBase64,
  generateQRBuffer,
  readQRFromImage,
} from "../../server/utils/qr.js";

describe("qr: generate + decode", () => {
  it("generateQRBase64 returns a PNG data URL", async () => {
    const url = await generateQRBase64("hello");
    expect(url.startsWith("data:image/png;base64,")).toBeTruthy();
  });

  it("generateQRBuffer → readQRFromImage roundtrip", async () => {
    const content = `https://example.test/r/${randomUUID()}`;
    const png = await generateQRBuffer(content);
    const decoded = await readQRFromImage(png);
    expect(decoded).toBe(content);
  });

  // Regression test: readQRFromImage previously let sharp throw on
  // non-image input, crashing verify-image.post.ts as an unhandled 500
  // instead of the clean 422 the route expects for a null result.
  it("readQRFromImage returns null for non-image input instead of throwing", async () => {
    const res = await readQRFromImage(Buffer.from("not an image"));
    expect(res).toBe(null);
  });

  it("readQRFromImage returns null for images without QR", async () => {
    // 10x10 solid white PNG via sharp-compatible buffer.
    const sharp = (await import("sharp")).default;
    const blank = await sharp({
      create: {
        width: 32,
        height: 32,
        channels: 3,
        background: { r: 255, g: 255, b: 255 },
      },
    })
      .png()
      .toBuffer();
    const res = await readQRFromImage(blank);
    expect(res).toBe(null);
  });
});
