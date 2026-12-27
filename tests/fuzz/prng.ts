/**
 * Deterministic xoshiro128** seeded PRNG and byte/string mutators for
 * reproducible fuzzing. Override seed via FUZZ_SEED and budget via FUZZ_ITERATIONS.
 */

export class SeededPRNG {
  private s0: number;
  private s1: number;
  private s2: number;
  private s3: number;

  constructor(public readonly seed: number) {
    // SplitMix32 seed expansion
    let z = seed >>> 0;
    const nextSeed = () => {
      z = (z + 0x9e3779b9) >>> 0;
      let t = z ^ (z >>> 16);
      t = Math.imul(t, 0x85ebca6b) >>> 0;
      t = t ^ (t >>> 13);
      t = Math.imul(t, 0xc2b2ae35) >>> 0;
      return (t ^ (t >>> 16)) >>> 0;
    };
    this.s0 = nextSeed();
    this.s1 = nextSeed();
    this.s2 = nextSeed();
    this.s3 = nextSeed();
  }

  /** Uniform uint32 in [0, 2^32 - 1]. */
  nextU32(): number {
    const rotl = (x: number, k: number) => ((x << k) | (x >>> (32 - k))) >>> 0;
    const result = Math.imul(rotl(Math.imul(this.s1, 5) >>> 0, 7), 9) >>> 0;
    const t = (this.s1 << 9) >>> 0;
    this.s2 = (this.s2 ^ this.s0) >>> 0;
    this.s3 = (this.s3 ^ this.s1) >>> 0;
    this.s1 = (this.s1 ^ this.s2) >>> 0;
    this.s0 = (this.s0 ^ this.s3) >>> 0;
    this.s2 = (this.s2 ^ t) >>> 0;
    this.s3 = rotl(this.s3, 11);
    return result;
  }

  /** Uniform float in [0, 1). */
  nextFloat(): number {
    return this.nextU32() / 0x100000000;
  }

  /** Uniform integer in [min, max] inclusive. */
  int(min: number, max: number): number {
    if (max <= min) return min;
    return min + (this.nextU32() % (max - min + 1));
  }

  bool(prob = 0.5): boolean {
    return this.nextFloat() < prob;
  }

  pick<T>(items: readonly T[]): T {
    return items[this.int(0, items.length - 1)]!;
  }

  bytes(minLen: number, maxLen: number): Buffer {
    const len = this.int(minLen, maxLen);
    const buf = Buffer.allocUnsafe(len);
    for (let i = 0; i < len; i++) {
      buf[i] = this.nextU32() & 0xff;
    }
    return buf;
  }

  asciiString(minLen: number, maxLen: number): string {
    const len = this.int(minLen, maxLen);
    let out = "";
    for (let i = 0; i < len; i++) {
      out += String.fromCharCode(this.int(0, 127));
    }
    return out;
  }

  /** Apply random structure-breaking mutations (bit flip, byte replace, truncate, splice). */
  mutateBuffer(original: Buffer): Buffer {
    const buf = Buffer.from(original);
    const op = this.int(0, 4);
    if (buf.length === 0) return this.bytes(1, 16);

    switch (op) {
      case 0: {
        // Flip 1..4 random bits
        const flips = this.int(1, 4);
        for (let i = 0; i < flips; i++) {
          const idx = this.int(0, buf.length - 1);
          buf[idx] = buf[idx]! ^ (1 << this.int(0, 7));
        }
        return buf;
      }
      case 1: {
        // Truncate to random length
        return buf.subarray(0, this.int(0, Math.max(0, buf.length - 1)));
      }
      case 2: {
        // Append random bytes
        return Buffer.concat([buf, this.bytes(1, 32)]);
      }
      case 3: {
        // Overwrite random slice with interesting boundary bytes
        const interesting = [0x00, 0x01, 0x7f, 0x80, 0xff];
        const start = this.int(0, buf.length - 1);
        const count = this.int(1, Math.min(8, buf.length - start));
        for (let i = 0; i < count; i++) {
          buf[start + i] = this.pick(interesting);
        }
        return buf;
      }
      default: {
        // Delete random middle chunk
        const start = this.int(0, buf.length - 1);
        const end = this.int(start, buf.length);
        return Buffer.concat([buf.subarray(0, start), buf.subarray(end)]);
      }
    }
  }
}

export function getFuzzConfig(defaultIterations: number): { seed: number; iterations: number } {
  const seedEnv = Number(process.env.FUZZ_SEED);
  const iterEnv = Number(process.env.FUZZ_ITERATIONS);
  return {
    seed: Number.isFinite(seedEnv) ? seedEnv >>> 0 : 0x5a17c0de,
    iterations: Number.isFinite(iterEnv) && iterEnv > 0 ? Math.floor(iterEnv) : defaultIterations,
  };
}
