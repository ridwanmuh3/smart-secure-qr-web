import { performance } from "node:perf_hooks";
import { readFileSync, existsSync } from "node:fs";
import { resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { randomUUID } from "node:crypto";

import {
  hashSHA3,
  generateKeyPair,
  sign,
  verify,
  type KeyPair,
} from "../server/utils/crypto.js";

import { generateQRBuffer } from "../server/utils/qr.js";
import { embedQRInPDF } from "../server/utils/pdf.js";
import { tlockEncrypt, tlockDecrypt } from "../server/utils/tlock.js";

// =====================================================
// CONFIG
// =====================================================

// 🔥 DEBUG MODE
const DEBUG = false;

const FILES = DEBUG
  ? ["10mb.pdf"]
  : [
      "10mb.pdf",
      "20mb.pdf",
      "30mb.pdf",
      "40mb.pdf",
      "50mb.pdf",
      "60mb.pdf",
      "70mb.pdf",
      "80mb.pdf",
      "90mb.pdf",
      "100mb.pdf",
    ];

const WARMUP = DEBUG ? 1 : 5;
const RUNS = DEBUG ? 3 : 15;

// Drand quicknet round period = 3s.
// TTL=5s = 1-2 rounds ahead. Wait TTL+3s buffer before decrypt.
const TLOCK_TTL_MS = 5_000;

// Encrypt is network-bound (drand chain info fetch + IBE).
// Measure a few samples; first is cold, rest hit HttpCachingChain cache.
const N_ENC_SAMPLES = 15;

// =====================================================
// PATH
// =====================================================

const __dirname = dirname(fileURLToPath(import.meta.url));
const DATASET_DIR = resolve(__dirname, "./dataset");

// =====================================================
// DATASET VALIDATION
// =====================================================

console.log("📂 Validating dataset...");

for (const name of FILES) {
  const path = resolve(DATASET_DIR, name);
  if (!existsSync(path)) throw new Error(`File not found: ${path}`);
  console.log(`  Found ${name}`);
}

function loadFile(name: string): Buffer {
  return readFileSync(resolve(DATASET_DIR, name));
}

// =====================================================
// CORE PIPELINE
// =====================================================

const key: KeyPair = await generateKeyPair();

// preCiphertext: real tlock ciphertext from pre-encrypt phase.
// Passed in so decrypt is benchmarked without re-encrypting per run.
async function runPipeline(
  file: Buffer,
  fileName: string,
  preCiphertext: string,
) {
  const baseHeap = process.memoryUsage().heapUsed;
  let peakDelta = 0;

  const mark = () => {
    const delta = process.memoryUsage().heapUsed - baseHeap;
    if (delta > peakDelta) peakDelta = delta;
  };

  // QR + EMBED
  const t0 = performance.now();
  const qr = await generateQRBuffer("test");
  const doc = await embedQRInPDF(file, qr, {
    position: "bottom-right",
    page: 0,
    sizeMM: 30,
    secureId: randomUUID(),
  });
  const qrGenMs = performance.now() - t0;
  mark();

  // HASH
  const hash = hashSHA3(doc);
  const hashBytes = Buffer.from(hash, "hex");

  // SIGN
  const t1 = performance.now();
  const sig = await sign(key.privateKeyB64, hashBytes);
  const sigMs = performance.now() - t1;
  mark();

  // DECRYPT — real drand beacon fetch + IBE decrypt.
  // First call per round fetches beacon from network; subsequent calls hit
  // HttpCachingChain cache, measuring pure IBE decrypt latency.
  const t2 = performance.now();
  await tlockDecrypt(preCiphertext);
  const decMs = performance.now() - t2;
  mark();

  // VERIFY ECDSA
  const t3 = performance.now();
  const ok = await verify(key.publicKeyB64, hashBytes, sig);
  const verifyMs = performance.now() - t3;
  mark();

  if (!ok) throw new Error(`Verify failed: ${fileName}`);

  return { qrGenMs, sigMs, decMs, verifyMs, peakHeapBytes: peakDelta };
}

// =====================================================
// UTILS
// =====================================================

function median(arr: number[]) {
  const s = [...arr].sort((a, b) => a - b);
  const mid = Math.floor(s.length / 2);
  return s.length % 2 === 1 ? s[mid]! : (s[mid - 1]! + s[mid]!) / 2;
}

function fmt(ms: number) {
  return ms >= 1000 ? `${(ms / 1000).toFixed(2)} s` : `${ms.toFixed(2)} ms`;
}

// =====================================================
// MAIN
// =====================================================

async function main() {
  console.log("\n🚀 START BENCHMARK\n");

  // PRE-ENCRYPT PHASE
  // Single shared unlockTime — all files encrypted to same round.
  // Wait once for all ciphertexts to become decryptable.
  const unlockTime = new Date(Date.now() + TLOCK_TTL_MS);
  const preEncData = new Map<
    string,
    { ciphertext: string; encMedianMs: number }
  >();

  // Prime drand HTTP connection + HttpCachingChain cache before measuring.
  // Without this, first 1-2 files absorb cold-start latency and skew their median.
  console.log("[Pre-encrypt] Warming drand connection...");
  {
    const warmPayload = Buffer.from("warmup");
    for (let w = 0; w < WARMUP; w++) {
      await tlockEncrypt(warmPayload, unlockTime);
    }
  }

  console.log(
    `[Pre-encrypt] TTL=${TLOCK_TTL_MS}ms, ${N_ENC_SAMPLES} samples per file...\n`,
  );

  for (const name of FILES) {
    const buf = loadFile(name);
    const hashBytes = Buffer.from(hashSHA3(buf), "hex");
    const sig = await sign(key.privateKeyB64, hashBytes);
    // innerPayload matches real pipeline: hash(32) + sig(~71) bytes
    const payload = Buffer.concat([hashBytes, sig]);

    const encTimes: number[] = [];
    let lastCiphertext = "";

    for (let i = 0; i < N_ENC_SAMPLES; i++) {
      const t = performance.now();
      const { ciphertext } = await tlockEncrypt(payload, unlockTime);
      encTimes.push(performance.now() - t);
      lastCiphertext = ciphertext;
    }

    const encMedianMs = median(encTimes);
    preEncData.set(name, { ciphertext: lastCiphertext, encMedianMs });
    console.log(`  ✔ ${name}: enc median = ${fmt(encMedianMs)}`);
  }

  // WAIT FOR ROUNDS
  // Wait until unlockTime has passed + 3s buffer for drand beacon propagation.
  const waitMs = Math.max(0, unlockTime.getTime() - Date.now()) + 3_000;
  console.log(
    `\n[Wait] ${(waitMs / 1000).toFixed(1)}s for drand rounds to pass...`,
  );
  for (let i = Math.ceil(waitMs / 1000); i > 0; i--) {
    process.stdout.write(`\r  ${i}s remaining...  `);
    await new Promise((r) => setTimeout(r, 1000));
  }
  console.log("\r  Rounds ready.                ");

  // RESULTS MAP
  const results = new Map<string, any[]>();
  for (const f of FILES) results.set(f, []);

  // WARMUP
  console.log("\n🔥 Warmup phase...\n");
  for (let i = 0; i < WARMUP; i++) {
    console.log(`-- Warmup ${i + 1}/${WARMUP}`);
    for (const name of FILES) {
      const { ciphertext } = preEncData.get(name)!;
      await runPipeline(loadFile(name), name, ciphertext);
    }
  }
  console.log("\n✅ Warmup done\n");

  // BENCHMARK RUNS
  for (let r = 0; r < RUNS; r++) {
    console.log(`\n=== RUN ${r + 1}/${RUNS} ===`);
    const order = [...FILES].sort(() => Math.random() - 0.5);

    for (const name of order) {
      (global as any).gc?.();
      const { ciphertext } = preEncData.get(name)!;
      const res = await runPipeline(loadFile(name), name, ciphertext);
      results.get(name)!.push(res);
    }
  }

  // RESULTS
  console.log("\n📊 FINAL RESULT (MEDIAN)\n");

  for (const name of FILES) {
    const runs = results.get(name)!;
    const { encMedianMs } = preEncData.get(name)!;

    console.log(name, {
      qr: fmt(median(runs.map((r) => r.qrGenMs))),
      sig: fmt(median(runs.map((r) => r.sigMs))),
      dec: fmt(median(runs.map((r) => r.decMs))),
      verify: fmt(median(runs.map((r) => r.verifyMs))),
      enc: `${fmt(encMedianMs)} (N=${N_ENC_SAMPLES}, pre-phase)`,
      memDelta: `${(median(runs.map((r) => r.peakHeapBytes)) / 1024 / 1024).toFixed(2)} MB`,
    });
  }

  console.log("\n🎉 DONE");
}

main().catch((err) => {
  console.error("\n❌ ERROR:", err);
});
