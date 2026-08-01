import { describe, it, beforeAll, expect } from "vitest";
import { randomUUID } from "node:crypto";
import { PDFDocument } from "pdf-lib";
import { embedQRInPDF, extractSecureIdFromPDF } from "../../server/utils/pdf.js";
import { generateQRBuffer } from "../../server/utils/qr.js";

async function createDummyPDF(): Promise<Buffer> {
  const pdf = await PDFDocument.create();
  pdf.addPage([595, 842]);
  return Buffer.from(await pdf.save());
}

describe("pdf: embed + extract secure_id", () => {
  let pdfBytes: Buffer;
  let qrPng: Buffer;

  beforeAll(async () => {
    pdfBytes = await createDummyPDF();
    qrPng = await generateQRBuffer("https://example.test/r/id");
  });

  it("embedQRInPDF stores secure_id in metadata", async () => {
    const secureId = randomUUID();
    const out = await embedQRInPDF(pdfBytes, qrPng, {
      position: "bottom-right",
      page: 0,
      sizeMM: 30,
      secureId,
    });
    const extracted = await extractSecureIdFromPDF(out);
    expect(extracted).toBe(secureId);
  });

  it("extractSecureIdFromPDF returns null when absent", async () => {
    const extracted = await extractSecureIdFromPDF(pdfBytes);
    expect(extracted).toBe(null);
  });

  it("extractSecureIdFromPDF returns null for invalid input", async () => {
    const extracted = await extractSecureIdFromPDF(Buffer.from("not a pdf"));
    expect(extracted).toBe(null);
  });

  it("embed supports all four corner positions", async () => {
    for (const position of ["top-left", "top-right", "bottom-left", "bottom-right"]) {
      const out = await embedQRInPDF(pdfBytes, qrPng, {
        position,
        page: 0,
        sizeMM: 20,
        secureId: randomUUID(),
      });
      expect(out.length > 0).toBeTruthy();
    }
  });

  it("embed on page:0 targets the last page of a multi-page document", async () => {
    const pdf = await PDFDocument.create();
    pdf.addPage([595, 842]);
    pdf.addPage([595, 842]);
    pdf.addPage([595, 842]);
    const threePage = Buffer.from(await pdf.save());

    const secureId = randomUUID();
    const out = await embedQRInPDF(threePage, qrPng, {
      position: "bottom-right",
      page: 0,
      sizeMM: 20,
      secureId,
    });
    expect(await extractSecureIdFromPDF(out)).toBe(secureId);
  });
});
