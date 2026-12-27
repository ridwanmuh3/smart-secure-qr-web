import type { CloneRiskLevel } from "#shared/types";

/**
 * Exact reference implementation of public.record_qr_scan from db/schema.sql.
 * Used by both conformance tests and high-volume state-machine fuzzing.
 */
export interface CloneRiskState {
  scanCount: number;
  uniqueSources: Set<string>;
  score: number;
  level: CloneRiskLevel;
  lastScannedAtMs: number | null;
}

export interface CloneRiskStepOutput {
  scan_count: number;
  unique_source_count: number;
  clone_risk_score: number;
  clone_risk_level: CloneRiskLevel;
  cloning_suspected: boolean;
}

export function createCloneRiskState(): CloneRiskState {
  return {
    scanCount: 0,
    uniqueSources: new Set<string>(),
    score: 0,
    level: "low",
    lastScannedAtMs: null,
  };
}

export function stepRecordQrScan(
  state: CloneRiskState,
  sourceFingerprint: string,
  nowMs: number,
): CloneRiskStepOutput {
  if (!sourceFingerprint || sourceFingerprint.trim().length < 16) {
    throw new Error("Invalid scan source fingerprint");
  }

  const isNewSource = !state.uniqueSources.has(sourceFingerprint);
  const prevScanCount = state.scanCount;
  const prevScore = state.score;

  let deltaSeconds: number | null = null;
  let decay = 0;
  if (state.lastScannedAtMs !== null) {
    deltaSeconds = Math.max((nowMs - state.lastScannedAtMs) / 1000, 0);
    decay = Math.pow(0.5, deltaSeconds / 86400.0);
  }

  let eventScore = 0;
  if (prevScanCount > 0) {
    eventScore += isNewSource ? 45 : 5;
    if (deltaSeconds !== null) {
      if (deltaSeconds < 30) eventScore += 25;
      else if (deltaSeconds < 300) eventScore += 15;
      else if (deltaSeconds < 3600) eventScore += 5;
    }
    if (prevScanCount >= 5 && deltaSeconds !== null && deltaSeconds < 300) {
      eventScore += 10;
    }
  }

  const nextScanCount = prevScanCount + 1;
  if (isNewSource) state.uniqueSources.add(sourceFingerprint);

  // Matches Postgres ROUND(numeric) half-away-from-zero for non-negative numbers
  const rawScore = prevScore * decay + eventScore;
  const nextScore = Math.min(100, Math.max(0, Math.floor(rawScore + 0.5)));

  let nextLevel: CloneRiskLevel;
  if (nextScore >= 70) nextLevel = "high";
  else if (nextScore >= 35) nextLevel = "medium";
  else nextLevel = "low";

  state.scanCount = nextScanCount;
  state.score = nextScore;
  state.level = nextLevel;
  state.lastScannedAtMs = nowMs;

  return {
    scan_count: nextScanCount,
    unique_source_count: state.uniqueSources.size,
    clone_risk_score: nextScore,
    clone_risk_level: nextLevel,
    cloning_suspected: nextLevel !== "low",
  };
}
