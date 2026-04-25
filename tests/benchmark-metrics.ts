import { performance } from "node:perf_hooks";
import { readFileSync, existsSync } from "node:fs";
import { resolve, join, dirname } from "node:path";
import { randomUUID } from "node:crypto";
import { fileURLToPath } from "node:url";

import {
  hashSHA3,
  generateKeyPair,
  sign,
  verify,
} from "../server/utils/crypto.js";
import {
  generateQRBase64,
  generateQRBuffer,
  readQRFromImage,
} from "../server/utils/qr.js";
import { embedQRInPDF } from "../server/utils/pdf.js";
import { tlockEncrypt, tlockDecrypt } from "../server/utils/tlock.js";

// ─── Path Setup ───

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);
const DATASET_DIR = resolve(__dirname, "dataset");

// ─── Types ───

interface BenchmarkResult {
  name: string;
  n: number;
  min: number;
  max: number;
  avg: number;
  median: number;
  p95: number;
  stddev: number;
  memPeakMB: number;
  memAvgMB: number;
}

interface ComputedMetric {
  metric: string;
  description: string;
  value: string;
}

interface FileSummary {
  file: string;
  size: string;
  format: string;
  qrGenTime: number;
  signatureTime: number;
  verificationTime: number;
  encryptionOverhead: number;
  memoryPeakMB: number;
}

interface TestFile {
  name: string;
  label: string;
  format: string;
  data: Buffer;
}

interface PreEncrypted {
  ciphertext: string;
  innerPayload: Buffer;
  hashBytes: Buffer;
  innerSig: Buffer;
  outerData: Buffer;
  outerSig: Buffer;
}

// ─── Dataset File Mapping ───

const FILE_MAP: Array<{ label: string; files: Record<string, string> }> = [
  {
    label: "100 KB",
    files: {
      rtf: "file-sample_100kB.rtf",
      docx: "file-sample_100kB.docx",
      pdf: "file-sample_150kB.pdf",
    },
  },
  {
    label: "500 KB",
    files: {
      rtf: "file-sample_500kB.rtf",
      docx: "file-sample_500kB.docx",
      pdf: "file-example_PDF_500_kB.pdf",
    },
  },
  {
    label: "1 MB",
    files: {
      rtf: "file-sample_1MB.rtf",
      docx: "file-sample_1MB.docx",
      pdf: "file-example_PDF_1MB.pdf",
    },
  },
  {
    label: "5 MB",
    files: {
      rtf: "5mb.rtf",
      docx: "5mb.docx",
      pdf: "5-mb-example-file.pdf",
    },
  },
];

// ─── GC hint (use `node --expose-gc`) ───

const tryGC: () => void = (globalThis as any).gc
  ? () => (globalThis as any).gc()
  : () => {};

// ─── Benchmark Runner ───
//
// Stability protocol:
//   1. WARMUP_ITERS untimed runs prime caches, JIT, allocators, network clients.
//   2. First measured iteration is DISCARDED (cold-start outlier guard).
//   3. Remaining iterations sorted; report min/median/p95/max/avg + stddev.

const WARMUP_ITERS = 3;

async function benchmark(
  name: string,
  n: number,
  fn: () => void | Promise<void>,
): Promise<BenchmarkResult> {
  process.stdout.write(`  Running: ${name}...\r`);

  // Warmup — untimed, prime caches/JIT/network.
  for (let w = 0; w < WARMUP_ITERS; w++) {
    await fn();
  }
  tryGC();

  // Run n+1 iterations; discard index 0 (cold-start guard).
  const totalIters = n + 1;
  const durations: number[] = [];
  const heapSamples: number[] = [];

  for (let i = 0; i < totalIters; i++) {
    const start = performance.now();
    await fn();
    const dur = performance.now() - start;

    if (i === 0) continue; // discard first measured iteration

    durations.push(dur);
    heapSamples.push(process.memoryUsage().heapUsed);
  }

  tryGC();

  durations.sort((a, b) => a - b);
  const count = durations.length;
  const total = durations.reduce((sum, d) => sum + d, 0);
  const avg = total / count;
  const median =
    count % 2 === 0
      ? (durations[count / 2 - 1]! + durations[count / 2]!) / 2
      : durations[(count - 1) / 2]!;
  const p95 = durations[Math.min(count - 1, Math.floor(count * 0.95))]!;
  const variance = durations.reduce((s, d) => s + (d - avg) ** 2, 0) / count;
  const stddev = Math.sqrt(variance);

  const peakHeap = Math.max(...heapSamples);
  const avgHeap = heapSamples.reduce((s, h) => s + h, 0) / count;

  process.stdout.write(
    `  Done: ${name}                                        \r`,
  );

  return {
    name,
    n: count,
    min: durations[0]!,
    max: durations[count - 1]!,
    avg,
    median,
    p95,
    stddev,
    memPeakMB: peakHeap / (1024 * 1024),
    memAvgMB: avgHeap / (1024 * 1024),
  };
}

// ─── Formatting ───

function formatDuration(ms: number): string {
  if (ms >= 1000) return `${(ms / 1000).toFixed(3)} s`;
  return `${ms.toFixed(2)} ms`;
}

function formatMemory(mb: number): string {
  if (mb >= 1024) return `${(mb / 1024).toFixed(2)} GB`;
  return `${mb.toFixed(2)} MB`;
}

function printTable(title: string, results: BenchmarkResult[]) {
  if (results.length === 0) return;

  const maxName = Math.max(
    ...results.map((r) => r.name.length),
    "Metric".length,
  );

  console.log();
  console.log(`### ${title}`);
  console.log();
  console.log(
    `| ${"Metric".padEnd(maxName)} | N   | ${"Min".padEnd(10)} | ${"Median".padEnd(10)} | ${"P95".padEnd(10)} | ${"Max".padEnd(10)} | ${"Avg".padEnd(10)} | ${"StdDev".padEnd(10)} |`,
  );
  console.log(
    `| ${"-".repeat(maxName)} | --- | ${"-".repeat(10)} | ${"-".repeat(10)} | ${"-".repeat(10)} | ${"-".repeat(10)} | ${"-".repeat(10)} | ${"-".repeat(10)} |`,
  );

  for (const r of results) {
    console.log(
      `| ${r.name.padEnd(maxName)} | ${String(r.n).padEnd(3)} | ${formatDuration(r.min).padEnd(10)} | ${formatDuration(r.median).padEnd(10)} | ${formatDuration(r.p95).padEnd(10)} | ${formatDuration(r.max).padEnd(10)} | ${formatDuration(r.avg).padEnd(10)} | ${formatDuration(r.stddev).padEnd(10)} |`,
    );
  }
}

// ─── Computed Metrics ───

function findResult(
  results: BenchmarkResult[],
  pattern: string,
): BenchmarkResult | undefined {
  return results.find((r) => r.name.includes(pattern));
}

function computeMetrics(
  results: BenchmarkResult[],
  file: TestFile,
): { computed: ComputedMetric[]; summary: FileSummary } {
  // Use median as primary statistic — robust to outliers, matches "consistent" ask.
  const signInner = findResult(results, "Sign (inner)");
  const signOuter = findResult(results, "Sign (outer)");
  const verifyInner = findResult(results, "Verify (inner)");
  const verifyOuter = findResult(results, "Verify (outer)");
  const qrGen = findResult(results, "QR Code Generation");
  const qrDecode = findResult(results, "QR Code Decode");
  const pdfEmbed = findResult(results, "PDF Embed QR");
  const tlockEnc = findResult(results, "Time-Lock Encrypt");
  const tlockDec = findResult(results, "Time-Lock Decrypt");
  const fullGen = findResult(results, "Full QR Generation");
  const fullVerify = findResult(results, "Full Verification");
  const hashing = findResult(results, "Document Hashing");

  const signatureTime = (signInner?.median ?? 0) + (signOuter?.median ?? 0);
  const verificationTime =
    (verifyInner?.median ?? 0) + (verifyOuter?.median ?? 0);
  const qrGenTime = fullGen?.median ?? qrGen?.median ?? 0;
  const encryptionOverhead = tlockEnc?.median ?? 0;
  const memoryPeakMB = Math.max(...results.map((r) => r.memPeakMB));

  const computed: ComputedMetric[] = [
    {
      metric: "QR Generation Time",
      description: fullGen
        ? "Hash + Sign + TLock + (PDF embed) + QR (full pipeline)"
        : "QR image generation only",
      value: formatDuration(qrGenTime),
    },
    {
      metric: "Signature Time",
      description: `Inner (${formatDuration(signInner?.median ?? 0)}) + Outer (${formatDuration(signOuter?.median ?? 0)})`,
      value: formatDuration(signatureTime),
    },
    {
      metric: "Verification Time",
      description: `Inner (${formatDuration(verifyInner?.median ?? 0)}) + Outer (${formatDuration(verifyOuter?.median ?? 0)})`,
      value: formatDuration(verificationTime),
    },
    {
      metric: "Encryption Overhead",
      description: "Time-lock encrypt via Drand network",
      value: tlockEnc ? formatDuration(encryptionOverhead) : "N/A (skipped)",
    },
    {
      metric: "Decryption Overhead",
      description: "Time-lock decrypt via Drand network",
      value: tlockDec ? formatDuration(tlockDec.median) : "N/A (skipped)",
    },
    {
      metric: "Memory Usage (Peak)",
      description: "Peak heap memory during benchmarks",
      value: formatMemory(memoryPeakMB),
    },
  ];

  if (qrDecode) {
    computed.push({
      metric: "QR Decode Time",
      description: "sharp decode + jsQR parse",
      value: formatDuration(qrDecode.median),
    });
  }

  if (pdfEmbed) {
    computed.push({
      metric: "PDF Embed Time",
      description: "pdf-lib load + embed QR + save",
      value: formatDuration(pdfEmbed.median),
    });
  }

  if (fullGen) {
    const tlockPct =
      encryptionOverhead > 0
        ? ((encryptionOverhead / fullGen.median) * 100).toFixed(1)
        : "0";
    computed.push({
      metric: "TLock % of Full Gen",
      description: "Time-lock encrypt share of full QR generation",
      value: `${tlockPct}%`,
    });
  }

  if (fullVerify) {
    computed.push({
      metric: "Full Verify Time",
      description: "Hash + Outer verify + TLock decrypt + Inner verify",
      value: formatDuration(fullVerify.median),
    });
  }

  if (hashing) {
    const throughputMBs =
      file.data.length / (1024 * 1024) / (hashing.median / 1000);
    computed.push({
      metric: "Hash Throughput",
      description: `SHA3-256 throughput for ${file.label} file`,
      value: `${throughputMBs.toFixed(2)} MB/s`,
    });
  }

  return {
    computed,
    summary: {
      file: file.name,
      size: file.label,
      format: file.format.toUpperCase(),
      qrGenTime,
      signatureTime,
      verificationTime,
      encryptionOverhead,
      memoryPeakMB,
    },
  };
}

function printComputedMetrics(title: string, metrics: ComputedMetric[]) {
  const maxMetric = Math.max(
    ...metrics.map((m) => m.metric.length),
    "Metric".length,
  );
  const maxDesc = Math.max(
    ...metrics.map((m) => m.description.length),
    "Description".length,
  );
  const maxVal = Math.max(
    ...metrics.map((m) => m.value.length),
    "Value".length,
  );

  console.log();
  console.log(`### Computed Metrics: ${title}`);
  console.log();
  console.log(
    `| ${"Metric".padEnd(maxMetric)} | ${"Description".padEnd(maxDesc)} | ${"Value".padEnd(maxVal)} |`,
  );
  console.log(
    `| ${"-".repeat(maxMetric)} | ${"-".repeat(maxDesc)} | ${"-".repeat(maxVal)} |`,
  );

  for (const m of metrics) {
    console.log(
      `| ${m.metric.padEnd(maxMetric)} | ${m.description.padEnd(maxDesc)} | ${m.value.padEnd(maxVal)} |`,
    );
  }
}

function printCrossFileSummary(summaries: FileSummary[]) {
  console.log();
  console.log("========================================================");
  console.log("  Result Summary (median values)");
  console.log("========================================================");
  console.log();

  const headers = [
    "Filename",
    "QR Generation",
    "Signature Time",
    "Verification Time",
    "Encryption Overhead",
    "Peak Memory Usage",
  ] as const;

  const rows = summaries.map((s) => [
    s.file,
    formatDuration(s.qrGenTime),
    formatDuration(s.signatureTime),
    formatDuration(s.verificationTime),
    s.encryptionOverhead > 0 ? formatDuration(s.encryptionOverhead) : "N/A",
    formatMemory(s.memoryPeakMB),
  ]);

  // Column widths fit header and widest row cell.
  const widths = headers.map((h, i) =>
    Math.max(h.length, ...rows.map((r) => r[i]!.length)),
  );

  const fmtRow = (cells: readonly string[]) =>
    `| ${cells.map((c, i) => c.padEnd(widths[i]!)).join(" | ")} |`;

  console.log(fmtRow(headers));
  console.log(`| ${widths.map((w) => "-".repeat(w)).join(" | ")} |`);
  for (const r of rows) console.log(fmtRow(r));
}

// ─── File Loader ───

function loadTestFiles(): TestFile[] {
  const files: TestFile[] = [];

  for (const group of FILE_MAP) {
    for (const [format, filename] of Object.entries(group.files)) {
      const filePath = join(DATASET_DIR, filename);
      if (!existsSync(filePath)) {
        console.warn(`  WARNING: ${filename} not found, skipping`);
        continue;
      }
      files.push({
        name: filename,
        label: group.label,
        format,
        data: readFileSync(filePath),
      });
    }
  }

  return files;
}

// ─── Inner Payload Builder (matches server/api/issuer/generate.post.ts) ───

async function buildInnerPayload(
  hashBytes: Buffer,
  privateKeyB64: string,
  fileName: string,
  secureId: string = randomUUID(),
): Promise<{ innerPayload: Buffer; innerSig: Buffer }> {
  const innerSig = await sign(privateKeyB64, hashBytes);
  const uuidBytes = Buffer.from(secureId.replace(/-/g, ""), "hex");
  const sigLenBuf = Buffer.alloc(2);
  sigLenBuf.writeUInt16BE(innerSig.length);

  const innerPayload = Buffer.concat([
    uuidBytes,
    hashBytes,
    sigLenBuf,
    innerSig,
    Buffer.from(fileName, "utf-8"),
  ]);

  return { innerPayload, innerSig };
}

function buildOuterData(ciphertext: string): {
  outerData: Buffer;
  timestampBuf: Buffer;
} {
  const timestamp = Math.floor(Date.now() / 1000) + 30;
  const timestampBuf = Buffer.alloc(8);
  timestampBuf.writeBigInt64LE(BigInt(timestamp));
  const outerData = Buffer.concat([
    timestampBuf,
    Buffer.from(ciphertext, "utf-8"),
  ]);
  return { outerData, timestampBuf };
}

// ─── Main ───

async function main() {
  const args = process.argv.slice(2);
  const skipTLock = args.includes("--skip-tlock");
  const skipFull = args.includes("--skip-full");
  const n =
    parseInt(args.find((a) => a.startsWith("--n="))?.split("=")[1] || "") ||
    100;

  console.log("========================================================");
  console.log("  Smart Secure QR Code - Benchmark Suite");
  console.log("========================================================");
  console.log();

  const files = loadTestFiles();
  if (files.length === 0) {
    console.error("ERROR: No test files found in", DATASET_DIR);
    console.error("Ensure test datasets exist in tests/dataset/");
    process.exit(1);
  }

  console.log(`Loaded ${files.length} test files`);
  console.log(
    `Iterations per test: ${n} (+${WARMUP_ITERS} warmup, +1 discarded cold-start)`,
  );
  if ((globalThis as any).gc) console.log("GC hints: ENABLED (--expose-gc)");
  else
    console.log(
      "GC hints: disabled (run with `node --expose-gc` for more stable memory samples)",
    );
  if (skipTLock) console.log("Time-lock benchmarks: SKIPPED");
  if (skipFull) console.log("Full workflow benchmarks: SKIPPED");
  console.log();

  const keyPair: Awaited<ReturnType<typeof generateKeyPair>> =
    await generateKeyPair();

  // ─── Pre-encrypt payloads for decrypt/verification benchmarks ───

  const preEncMap = new Map<string, PreEncrypted>();
  const needPreEnc = !skipTLock || !skipFull;

  if (needPreEnc) {
    console.log("[Setup] Pre-encrypting payloads for decrypt benchmarks...");
    let encFailed = false;

    for (const f of files) {
      if (encFailed) break;

      const hashBytes = Buffer.from(hashSHA3(f.data), "hex");
      const { innerPayload, innerSig } = await buildInnerPayload(
        hashBytes,
        keyPair.privateKeyB64,
        f.name,
      );

      try {
        const unlockTime = new Date(Date.now() + 30_000);
        const { ciphertext } = await tlockEncrypt(innerPayload, unlockTime);
        const { outerData } = buildOuterData(ciphertext);
        const outerSig = await sign(keyPair.privateKeyB64, outerData);

        preEncMap.set(f.name, {
          ciphertext,
          innerPayload,
          hashBytes,
          innerSig,
          outerData,
          outerSig,
        });
        console.log(`  Encrypted: ${f.name}`);
      } catch (e: any) {
        console.warn(`  WARNING: Failed to encrypt ${f.name}: ${e.message}`);
        console.warn("  Time-lock and full benchmarks will be skipped.");
        encFailed = true;
      }
    }

    if (preEncMap.size > 0) {
      const waitSeconds = 35;
      console.log();
      console.log(
        `[Setup] Waiting for time-lock rounds to pass (${waitSeconds}s)...`,
      );
      for (let i = waitSeconds; i > 0; i--) {
        process.stdout.write(`\r  ${i} seconds remaining...  `);
        await new Promise((resolve) => setTimeout(resolve, 1000));
      }
      console.log("\r  Time-lock rounds ready.               ");
      console.log();
    }
  }

  // ─── Run Benchmarks Per File ───

  const allSummaries: FileSummary[] = [];

  // Shared QR image buffer for decode benchmark — generated once.
  const decodeTargetBuf = await generateQRBuffer(randomUUID());

  for (const f of files) {
    console.log(
      `--- Benchmark: ${f.name} (${f.label}, ${f.data.length.toLocaleString()} bytes) ---`,
    );

    const results: BenchmarkResult[] = [];
    const pe = preEncMap.get(f.name);
    const isPdf = f.format === "pdf";

    // 1. Document Hashing (SHA3-256)
    results.push(
      await benchmark(`Document Hashing (SHA3-256, ${f.label})`, n, () => {
        hashSHA3(f.data);
      }),
    );

    // 2. ECDSA P-256 Key Generation
    results.push(
      await benchmark("ECDSA P-256 Key Generation", n, async () => {
        await generateKeyPair();
      }),
    );

    // 3. ECDSA P-256 Sign (inner) — sign document hash
    const hashHex = hashSHA3(f.data);
    const hashBytes = Buffer.from(hashHex, "hex");

    results.push(
      await benchmark("ECDSA P-256 Sign (inner)", n, async () => {
        await sign(keyPair.privateKeyB64, hashBytes);
      }),
    );

    // 4. ECDSA P-256 Sign (outer) — sign timestamp + encrypted payload
    let outerDataForSign: Buffer;
    if (pe) {
      outerDataForSign = pe.outerData;
    } else {
      const timestampBuf = Buffer.alloc(8);
      timestampBuf.writeBigInt64LE(BigInt(Math.floor(Date.now() / 1000)));
      outerDataForSign = Buffer.concat([timestampBuf, Buffer.alloc(256)]);
    }

    results.push(
      await benchmark("ECDSA P-256 Sign (outer)", n, async () => {
        await sign(keyPair.privateKeyB64, outerDataForSign);
      }),
    );

    // 5. ECDSA P-256 Verify (inner)
    const innerSigForVerify = await sign(keyPair.privateKeyB64, hashBytes);

    results.push(
      await benchmark("ECDSA P-256 Verify (inner)", n, async () => {
        await verify(keyPair.publicKeyB64, hashBytes, innerSigForVerify);
      }),
    );

    // 6. ECDSA P-256 Verify (outer)
    const outerSigForVerify = await sign(
      keyPair.privateKeyB64,
      outerDataForSign,
    );

    results.push(
      await benchmark("ECDSA P-256 Verify (outer)", n, async () => {
        await verify(keyPair.publicKeyB64, outerDataForSign, outerSigForVerify);
      }),
    );

    // 7. QR Code Generation (base64 data URL — as used by client)
    const qrContent = randomUUID();

    results.push(
      await benchmark("QR Code Generation", n, async () => {
        await generateQRBase64(qrContent);
      }),
    );

    // 8. QR Code Decode (sharp + jsQR) — matches verify-image.post.ts path
    results.push(
      await benchmark("QR Code Decode", n, async () => {
        await readQRFromImage(decodeTargetBuf);
      }),
    );

    // 9. PDF Embed QR (pdf-lib) — only for PDF inputs, matches issuer flow
    if (isPdf) {
      const qrPng = await generateQRBuffer(qrContent);
      results.push(
        await benchmark("PDF Embed QR", n, async () => {
          await embedQRInPDF(f.data, qrPng, {
            position: "bottom-right",
            page: 0,
            sizeMM: 30,
            secureId: randomUUID(),
          });
        }),
      );
    }

    // 10. Time-Lock Encrypt (Drand)
    if (!skipTLock) {
      const { innerPayload } = await buildInnerPayload(
        hashBytes,
        keyPair.privateKeyB64,
        f.name,
      );

      results.push(
        await benchmark("Time-Lock Encrypt (Drand)", n, async () => {
          await tlockEncrypt(innerPayload, new Date(Date.now() + 30_000));
        }),
      );
    }

    // 11. Time-Lock Decrypt (Drand)
    if (!skipTLock && pe) {
      results.push(
        await benchmark("Time-Lock Decrypt (Drand)", n, async () => {
          await tlockDecrypt(pe.ciphertext);
        }),
      );
    }

    // 12. Full QR Generation — matches server/api/issuer/generate.post.ts
    if (!skipFull) {
      const qrPngForFull = isPdf ? await generateQRBuffer(qrContent) : null;

      results.push(
        await benchmark("**Full QR Generation**", n, async () => {
          const secureId = randomUUID();

          // PDF: embed QR first so hash covers the modified document.
          let docBytes: Buffer = f.data;
          if (isPdf && qrPngForFull) {
            docBytes = await embedQRInPDF(f.data, qrPngForFull, {
              position: "bottom-right",
              page: 0,
              sizeMM: 30,
              secureId,
            });
          }

          // Hash final document
          const h = hashSHA3(docBytes);
          const hb = Buffer.from(h, "hex");

          // Build inner payload (sign + pack)
          const { innerPayload: ip } = await buildInnerPayload(
            hb,
            keyPair.privateKeyB64,
            f.name,
            secureId,
          );

          // Time-lock encrypt
          const { ciphertext } = await tlockEncrypt(
            ip,
            new Date(Date.now() + 30_000),
          );

          // Outer sign
          const { outerData: od } = buildOuterData(ciphertext);
          await sign(keyPair.privateKeyB64, od);

          // QR code (base64 for client)
          await generateQRBase64(`https://example.test/r/${secureId}`);
        }),
      );
    }

    // 13. Full Verification — matches server/api/verifier/verify.post.ts
    if (!skipFull && pe) {
      results.push(
        await benchmark("**Full Verification**", n, async () => {
          // Uploaded document hash check (verify-document path)
          const uploadedHash = hashSHA3(f.data);

          // Outer signature
          if (!(await verify(keyPair.publicKeyB64, pe.outerData, pe.outerSig)))
            return;

          // Time-lock decrypt
          const decrypted = await tlockDecrypt(pe.ciphertext);
          if (decrypted.length < 50) return;

          // Parse inner payload
          const innerHash = decrypted.subarray(16, 48);
          const sigLen = decrypted.readUInt16BE(48);
          const innerSig = decrypted.subarray(50, 50 + sigLen);

          // Inner signature
          if (!(await verify(keyPair.publicKeyB64, innerHash, innerSig)))
            return;

          // Hash consistency (inner vs uploaded)
          if (innerHash.toString("hex") !== uploadedHash) {
            // deliberately no-op; timing must include the comparison
          }
        }),
      );
    }

    printTable(`${f.name} (${f.label}, ${f.format.toUpperCase()})`, results);

    const { computed, summary } = computeMetrics(results, f);
    printComputedMetrics(
      `${f.name} (${f.label}, ${f.format.toUpperCase()})`,
      computed,
    );
    allSummaries.push(summary);

    console.log();
  }

  printCrossFileSummary(allSummaries);

  console.log();
  console.log("========================================================");
  console.log("  Benchmark Complete");
  console.log("========================================================");
}

main().catch(console.error);
