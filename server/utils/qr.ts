import QRCode from "qrcode";
import jsQR from "jsqr";
import sharp from "sharp";

const QR_OPTIONS = {
  errorCorrectionLevel: "Q" as const,
  margin: 2,
  width: 400,
  color: { dark: "#000000", light: "#ffffff" },
};

/** Generate QR code as base64 PNG data URI. */
export function generateQRBase64(content: string): Promise<string> {
  return QRCode.toDataURL(content, QR_OPTIONS);
}

/** Generate QR code as PNG buffer. */
export function generateQRBuffer(content: string): Promise<Buffer> {
  return QRCode.toBuffer(content, { ...QR_OPTIONS, type: "png" });
}

/**
 * Read QR code from image buffer. Returns decoded text or null
 * (including when the buffer is not a decodable image).
 */
export async function readQRFromImage(imageBuffer: Buffer): Promise<string | null> {
  try {
    const { data, info } = await sharp(imageBuffer)
      .ensureAlpha()
      .raw()
      .toBuffer({ resolveWithObject: true });

    const result = jsQR(new Uint8ClampedArray(data), info.width, info.height);
    return result?.data ?? null;
  } catch {
    return null;
  }
}
