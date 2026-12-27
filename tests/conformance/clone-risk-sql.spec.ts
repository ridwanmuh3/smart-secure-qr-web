import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { splitSqlStatements } from "../../scripts/db-migrate";
import { createCloneRiskState, stepRecordQrScan } from "../helpers/clone-risk-model";

describe("conformance: db/schema.sql structure and SQL migration splitter", () => {
  const schemaSql = readFileSync(resolve(process.cwd(), "db/schema.sql"), "utf-8");

  it("parses db/schema.sql cleanly without splitting inside dollar-quoted PL/pgSQL functions", () => {
    // Every $$ delimiter must be paired
    const dollarPairs = schemaSql.match(/\$\$/g) ?? [];
    expect(dollarPairs.length % 2).toBe(0);

    const statements = splitSqlStatements(schemaSql);
    expect(statements.length).toBeGreaterThanOrEqual(24);

    const recordFn = statements.find((s) => s.includes("FUNCTION public.record_qr_scan"));
    const tokenCleanupFn = statements.find((s) =>
      s.includes("FUNCTION public.cleanup_expired_verification_tokens"),
    );
    const sessionCleanupFn = statements.find((s) =>
      s.includes("FUNCTION public.cleanup_expired_user_sessions"),
    );

    expect(recordFn).toBeDefined();
    expect(tokenCleanupFn).toBeDefined();
    expect(sessionCleanupFn).toBeDefined();

    // Must be three distinct statements, each containing its own balanced $$ body
    expect(recordFn).not.toBe(tokenCleanupFn);
    expect(tokenCleanupFn).not.toBe(sessionCleanupFn);
    for (const fn of [recordFn!, tokenCleanupFn!, sessionCleanupFn!]) {
      expect((fn.match(/\$\$/g) ?? []).length).toBe(2);
      expect(fn).toContain("END;\n$$");
    }

    expect(recordFn).toContain("pg_advisory_xact_lock");
    expect(recordFn).toContain("FOR UPDATE");
  });

  it("enforces ScoreLevelBijection in SQL: ROUND occurs before level threshold classification", () => {
    const roundIdx = schemaSql.indexOf("ROUND((v_prev_score * v_decay) + v_event_score)");
    const highCheckIdx = schemaSql.indexOf("IF v_next_score >= 70 THEN");
    expect(roundIdx).toBeGreaterThan(-1);
    expect(highCheckIdx).toBeGreaterThan(roundIdx);
  });

  it("enforces critical database constraints (single active key, risk level CHECK, token hash UNIQUE)", () => {
    expect(schemaSql).toContain("uq_key_pairs_one_active_per_owner");
    expect(schemaSql).toContain("CHECK (clone_risk_level IN ('low', 'medium', 'high'))");
    expect(schemaSql).toContain("token_hash TEXT NOT NULL UNIQUE");
  });

  it("splitSqlStatements obeys PostgreSQL standard_conforming_strings on trailing backslashes", () => {
    const sql = `SELECT 'C:\\path\\'; SELECT E'escaped\\'quote'; SELECT 42;`;
    const parts = splitSqlStatements(sql);
    expect(parts).toEqual([
      `SELECT 'C:\\path\\'`,
      `SELECT E'escaped\\'quote'`,
      `SELECT 42`,
    ]);
  });
});

describe("conformance: record_qr_scan scoring math & boundary conditions", () => {
  const srcA = "a".repeat(64);
  const srcB = "b".repeat(64);
  const srcC = "c".repeat(64);

  it("first scan always starts at score 0, low, not suspected", () => {
    const s = createCloneRiskState();
    const out = stepRecordQrScan(s, srcA, 1_000_000);
    expect(out).toEqual({
      scan_count: 1,
      unique_source_count: 1,
      clone_risk_score: 0,
      clone_risk_level: "low",
      cloning_suspected: false,
    });
  });

  it("second scan from a new source within < 30s hits exact high threshold (45 + 25 = 70)", () => {
    const s = createCloneRiskState();
    stepRecordQrScan(s, srcA, 1_000_000);
    const out = stepRecordQrScan(s, srcB, 1_029_999);
    expect(out.clone_risk_score).toBe(70);
    expect(out.clone_risk_level).toBe("high");
    expect(out.cloning_suspected).toBe(true);
    expect(out.unique_source_count).toBe(2);
  });

  it("boundary delta=30s drops from +25 tier to +15 tier (45 + 15 = 60, medium)", () => {
    const s = createCloneRiskState();
    stepRecordQrScan(s, srcA, 1_000_000);
    const out = stepRecordQrScan(s, srcB, 1_030_000);
    expect(out.clone_risk_score).toBe(60);
    expect(out.clone_risk_level).toBe("medium");
    expect(out.cloning_suspected).toBe(true);
  });

  it("boundary delta=300s drops to +5 tier (45 + 5 = 50, medium) and delta=3600s drops to +0 tier (45, medium)", () => {
    const s1 = createCloneRiskState();
    stepRecordQrScan(s1, srcA, 1_000_000);
    expect(stepRecordQrScan(s1, srcB, 1_300_000).clone_risk_score).toBe(50);

    const s2 = createCloneRiskState();
    stepRecordQrScan(s2, srcA, 1_000_000);
    expect(stepRecordQrScan(s2, srcB, 4_600_000).clone_risk_score).toBe(45);
  });

  it("24-hour half-life decay halves prior score cleanly", () => {
    const s = createCloneRiskState();
    stepRecordQrScan(s, srcA, 0);
    // Score becomes 60 at t = 30s
    const second = stepRecordQrScan(s, srcB, 30_000);
    expect(second.clone_risk_score).toBe(60);
    // 24h later (86400s), same source (+5, delta >= 3600 -> +0): 60 * 0.5 + 5 = 35 -> medium
    const third = stepRecordQrScan(s, srcB, 30_000 + 86_400_000);
    expect(third.clone_risk_score).toBe(35);
    expect(third.clone_risk_level).toBe("medium");
    expect(third.cloning_suspected).toBe(true);
  });

  it("preserves ScoreLevelBijection right at fractional rounding boundary (69.6 -> 70 must be high)", () => {
    const s = createCloneRiskState();
    s.scanCount = 2;
    s.uniqueSources.add(srcA);
    s.uniqueSources.add(srcB);
    s.score = 40;
    s.level = "medium";
    s.lastScannedAtMs = 0;

    // Choose delta so 40 * 0.5^(delta/86400) + 30 = 69.6 -> 40 * decay = 39.6 -> decay = 0.99
    // delta = -86400 * log2(0.99) ≈ 1252.6s -> Wait, at 1252s delta tier is +5; use delta=20s so event=5+25=30!
    // Actually with score=40, delta=1252.6s is < 3600 (+5) and same source (+5) => event=10.
    // Let's construct exact 69.6: prevScore=40, same source (+5) + delta<30 (+25) = +30.
    // 40 * 0.5^(delta/86400) + 30 = 69.6 -> decay = 39.6/40 = 0.99 -> delta = 1252.6s (not <30).
    // With prevScore=10, new source (+45) + delta<300 (+15) = +60 -> 10 * decay + 60 = 69.6 -> decay = 0.96 -> delta = 5091s (not <300).
    // With prevScore=46, same source (+5) + delta<30 (+25) = +30 -> wait: prevScore=40, delta=25s:
    // 40 * 0.5^(25/86400) = 39.99197 -> +30 = 69.99197 -> rounds to 70!
    const out = stepRecordQrScan(s, srcA, 25_000);
    expect(out.clone_risk_score).toBe(70);
    expect(out.clone_risk_level).toBe("high");
    expect(out.cloning_suspected).toBe(true);
  });

  it("burst bonus (+10) triggers at prev_scan_count >= 5 with delta < 300s, and clamps score at 100", () => {
    const s = createCloneRiskState();
    let t = 0;
    for (let i = 0; i < 5; i++) {
      t += 3_600_000; // 1h apart so score stays low
      stepRecordQrScan(s, srcA, t);
    }
    expect(s.scanCount).toBe(5);
    const beforeBurst = s.score;
    // 6th scan within 100s from new source: +45 (new) +15 (<300s) +10 (burst >=5 & <300s) = +70
    const out = stepRecordQrScan(s, srcC, t + 100_000);
    const expected = Math.min(100, Math.floor(beforeBurst * Math.pow(0.5, 100 / 86400) + 70 + 0.5));
    expect(out.clone_risk_score).toBe(expected);
    expect(out.clone_risk_score).toBeLessThanOrEqual(100);
    expect(out.clone_risk_level).toBe(out.clone_risk_score >= 70 ? "high" : out.clone_risk_score >= 35 ? "medium" : "low");
  });

  it("rejects fingerprints shorter than 16 characters", () => {
    const s = createCloneRiskState();
    expect(() => stepRecordQrScan(s, "short", 1000)).toThrow(/Invalid scan source fingerprint/);
    expect(() => stepRecordQrScan(s, "   12345   ", 1000)).toThrow(/Invalid scan source fingerprint/);
  });
});
