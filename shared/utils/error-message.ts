const SENSITIVE_PATTERNS = [
  /postgres(ql)?:/i,
  /\bneon(db)?\b|neondb_/i,
  /\bDATABASE_URL\b/i,
  /\bdb\/schema\.sql\b/i,
  /\bsqlstate\b/i,
  /password authentication failed/i,
  /permission denied for\b/i,
  /violates .+ constraint/i,
  /invalid input syntax for type/i,
  /advisory lock/i,
  /\b(select|insert|update|delete|relation|column|constraint|syntax error at or near)\b/i,
  /\b(econnrefused|enotfound|etimedout|econnreset|err_[a-z_]+)\b/i,
  /\b(stack|at\s+\S+\s+\(.*:\d+:\d+\))\b/i,
  /\/(home|usr|var|etc|app|shared|node_modules)\//i,
  /^\[(?:GET|POST|PUT|DELETE|PATCH)\]\s+"\/api\//i,
];

/** Return true if a string looks like an internal/technical error leak. */
export function containsSensitiveErrorDetail(message: string): boolean {
  if (!message) return false;
  return SENSITIVE_PATTERNS.some((re) => re.test(message));
}

/**
 * Normalize an arbitrary client-side fetch/runtime error into a safe,
 * user-facing message that never exposes URLs, stack traces, or DB internals.
 */
export function getSafeClientError(error: unknown, fallback: string): string {
  const err = error as any;
  const statusCode = Number(err?.statusCode ?? err?.response?.status ?? err?.data?.statusCode ?? 0);

  // Never show raw technical messages for 5xx server failures unless explicitly safe.
  const candidates = [
    err?.data?.statusMessage,
    err?.data?.message,
    err?.statusMessage,
  ];

  for (const raw of candidates) {
    if (typeof raw !== "string") continue;
    const trimmed = raw.trim();
    if (!trimmed || trimmed.length > 240) continue;
    if (containsSensitiveErrorDetail(trimmed)) continue;
    // Generic HTTP status phrases like "Internal Server Error" are unhelpful; use fallback.
    if (/^(internal server error|bad gateway|service unavailable|server error)$/i.test(trimmed)) {
      continue;
    }
    if (statusCode >= 500 && trimmed.includes("\n")) continue;
    return trimmed;
  }

  return fallback;
}
