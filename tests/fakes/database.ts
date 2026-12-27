import { randomUUID } from "node:crypto";
import type {
  Database,
  KeyPairListRow,
  KeyPairMeta,
  NewKeyPairInput,
  NewUserInput,
  QrPayloadInsert,
  ScanRiskRow,
  SigningKeyRow,
  UserRecord,
  UserSessionInsert,
  VerificationTokenInsert,
} from "../../server/utils/db";
import type { AuthUser, QRPayloadRow, ScanLog } from "#shared/types";

/**
 * In-memory implementation of the Database interface used by service
 * integration tests. Helper methods mirror the original test-fake helpers
 * (seed/rows/forceNextError/setRpcHandler) so test setup stays readable.
 */

type Row = Record<string, any>;
type DbError = { code?: string; message: string; details?: string; hint?: string };

type RpcHandler = (params: Record<string, any>) => { data: any; error: any } | Promise<{ data: any; error: any }>;

export class FakeDatabase implements Database {
  tables: Record<string, Row[]> = {
    users: [],
    user_sessions: [],
    qr_payloads: [],
    key_pairs: [],
    verification_tokens: [],
    scan_logs: [],
    qr_scan_sources: [],
    qr_scan_stats: [],
  };

  private rpcHandlers = new Map<string, RpcHandler>();
  private forcedErrors = new Map<string, DbError[]>();
  private counters = new Map<string, number>();

  /** Replace all rows in a table (test setup / seeding). */
  seed(table: string, rows: Row[]) {
    this.tables[table] = rows;
  }

  /** Read the current rows for a table (test assertions). */
  rows(table: string): Row[] {
    return this.tables[table] ?? [];
  }

  /** Override an RPC's behavior for a test (e.g. force a high clone-risk score). */
  setRpcHandler(name: string, handler: RpcHandler) {
    this.rpcHandlers.set(name, handler);
  }

  /**
   * Make the next matching operation on a table throw a database error
   * (test error paths). Repeated calls queue errors in order.
   */
  forceNextError(
    table: string,
    operation: "select" | "insert" | "update" | "delete",
    error: DbError = { code: "XX000", message: "forced test error" },
  ) {
    const key = `${table}:${operation}`;
    const queue = this.forcedErrors.get(key) ?? [];
    queue.push(error);
    this.forcedErrors.set(key, queue);
  }

  private consumeForcedError(table: string, operation: string) {
    const key = `${table}:${operation}`;
    const queue = this.forcedErrors.get(key);
    const error = queue?.shift();
    if (error) throw error;
  }

  private table(name: string): Row[] {
    if (!this.tables[name]) this.tables[name] = [];
    return this.tables[name]!;
  }

  asClient(): Database {
    return this;
  }

  async findUserByEmail(email: string): Promise<UserRecord | null> {
    this.consumeForcedError("users", "select");
    const row = this.rows("users").find((r) => r.email === email);
    return (row as UserRecord | undefined) ?? null;
  }

  async findUserById(id: string): Promise<UserRecord | null> {
    this.consumeForcedError("users", "select");
    const row = this.rows("users").find((r) => r.id === id);
    return (row as UserRecord | undefined) ?? null;
  }

  async createUser(input: NewUserInput): Promise<AuthUser> {
    this.consumeForcedError("users", "insert");
    if (this.rows("users").some((r) => r.email === input.email)) {
      throw { code: "23505", message: "duplicate key value violates unique constraint" };
    }
    const row: UserRecord = {
      id: input.id ?? randomUUID(),
      email: input.email,
      name: input.name,
      password_hash: input.password_hash,
      is_demo: input.is_demo,
      created_at: new Date().toISOString(),
    };
    this.table("users").push(row);
    return {
      id: row.id,
      email: row.email,
      name: row.name,
      is_demo: row.is_demo,
      created_at: row.created_at,
    };
  }

  async upsertDemoUser(input: Required<NewUserInput>): Promise<AuthUser> {
    this.consumeForcedError("users", "insert");
    // Mirror NeonDatabase: clean up any legacy demo row with same email under a different id.
    this.tables.users = this.rows("users").filter(
      (r) => !(r.email === input.email && r.id !== input.id && r.is_demo === true),
    );
    const existing = this.rows("users").find((r) => r.id === input.id);
    if (existing) {
      existing.email = input.email;
      existing.name = input.name;
      existing.password_hash = input.password_hash;
      existing.is_demo = true;
      return {
        id: existing.id,
        email: existing.email,
        name: existing.name,
        is_demo: true,
        created_at: existing.created_at,
      };
    }
    return this.createUser(input);
  }

  async insertUserSession(input: UserSessionInsert): Promise<void> {
    this.consumeForcedError("user_sessions", "insert");
    this.table("user_sessions").push({
      id: randomUUID(),
      user_id: input.user_id,
      token_hash: input.token_hash,
      expires_at: input.expires_at,
      revoked_at: null,
      created_at: new Date().toISOString(),
    });
  }

  async findActiveSessionUser(tokenHash: string, nowIso: string): Promise<AuthUser | null> {
    this.consumeForcedError("user_sessions", "select");
    const session = this.rows("user_sessions").find(
      (s) =>
        s.token_hash === tokenHash &&
        (s.revoked_at ?? null) === null &&
        String(s.expires_at) > nowIso,
    );
    if (!session) return null;
    const user = this.rows("users").find((u) => u.id === session.user_id);
    if (!user) return null;
    return {
      id: user.id,
      email: user.email,
      name: user.name,
      is_demo: Boolean(user.is_demo),
      created_at: String(user.created_at),
    };
  }

  async revokeUserSession(tokenHash: string, revokedAtIso: string): Promise<void> {
    this.consumeForcedError("user_sessions", "update");
    const session = this.rows("user_sessions").find(
      (s) => s.token_hash === tokenHash && (s.revoked_at ?? null) === null,
    );
    if (session) session.revoked_at = revokedAtIso;
  }

  async findActiveSigningKey(keyPairId: string, ownerId: string): Promise<SigningKeyRow | null> {
    this.consumeForcedError("key_pairs", "select");
    const row = this.rows("key_pairs").find(
      (r) =>
        r.id === keyPairId &&
        (r.owner_id ?? null) === ownerId &&
        (r.revoked_at ?? null) === null,
    );
    if (!row) return null;
    return {
      public_key: row.public_key,
      private_key: row.private_key ?? null,
      fingerprint: row.fingerprint,
    };
  }

  async insertQrPayload(payload: QrPayloadInsert): Promise<void> {
    this.consumeForcedError("qr_payloads", "insert");
    this.table("qr_payloads").push({
      created_at: new Date().toISOString(),
      ...payload,
    });
  }

  async listKeyPairs(ownerId: string): Promise<KeyPairListRow[]> {
    this.consumeForcedError("key_pairs", "select");
    return this.rows("key_pairs")
      .filter((r) => r.owner_id === ownerId)
      .sort((a, b) => String(b.created_at ?? "").localeCompare(String(a.created_at ?? "")))
      .map((k) => ({
        id: k.id,
        name: k.name,
        fingerprint: k.fingerprint,
        is_default: k.is_default,
        private_key: k.private_key ?? null,
        created_at: k.created_at ?? new Date().toISOString(),
        revoked_at: k.revoked_at ?? null,
      }));
  }

  async createKeyWithRotation(input: NewKeyPairInput): Promise<KeyPairMeta> {
    // Rotation runs first inside the transaction.
    this.consumeForcedError("key_pairs", "update");
    for (const row of this.rows("key_pairs")) {
      if (row.owner_id === input.owner_id && (row.revoked_at ?? null) === null) {
        row.revoked_at = input.rotated_at;
        row.is_default = false;
        row.revoked_reason = "rotated";
      }
    }

    this.consumeForcedError("key_pairs", "insert");
    const inserted: Row = {
      id: randomUUID(),
      name: input.name,
      public_key: input.public_key,
      private_key: input.private_key,
      fingerprint: input.fingerprint,
      owner_id: input.owner_id,
      is_default: true,
      revoked_at: null,
      revoked_reason: "",
      created_at: new Date().toISOString(),
    };
    this.table("key_pairs").push(inserted);
    return {
      id: inserted.id,
      name: inserted.name,
      fingerprint: inserted.fingerprint,
      is_default: inserted.is_default,
      created_at: inserted.created_at,
    };
  }

  async findKeyForRemove(id: string, ownerId: string) {
    this.consumeForcedError("key_pairs", "select");
    const row = this.rows("key_pairs").find((r) => r.id === id && r.owner_id === ownerId);
    if (!row) return null;
    return { id: row.id, revoked_at: row.revoked_at ?? null };
  }

  async deleteRevokedKey(id: string, ownerId: string): Promise<{ id: string } | null> {
    this.consumeForcedError("key_pairs", "delete");
    const rows = this.rows("key_pairs");
    const idx = rows.findIndex(
      (r) => r.id === id && r.owner_id === ownerId && (r.revoked_at ?? null) !== null,
    );
    if (idx < 0) return null;
    const [removed] = rows.splice(idx, 1);
    return { id: removed!.id };
  }

  async revokeKey(id: string, ownerId: string, revokedAt: string): Promise<{ id: string } | null> {
    this.consumeForcedError("key_pairs", "update");
    const row = this.rows("key_pairs").find(
      (r) => r.id === id && r.owner_id === ownerId && (r.revoked_at ?? null) === null,
    );
    if (!row) return null;
    row.revoked_at = revokedAt;
    row.is_default = false;
    row.revoked_reason = "revoked";
    return { id: row.id };
  }

  async setDefaultKey(id: string, ownerId: string): Promise<boolean> {
    const target = this.rows("key_pairs").find(
      (r) => r.id === id && r.owner_id === ownerId && (r.revoked_at ?? null) === null,
    );
    if (!target) return false;

    this.consumeForcedError("key_pairs", "update");
    for (const row of this.rows("key_pairs")) {
      if (row.owner_id === ownerId && (row.revoked_at ?? null) === null && row.id !== id) {
        row.is_default = false;
      }
    }
    this.consumeForcedError("key_pairs", "update");
    target.is_default = true;
    return true;
  }

  async findPublicKeyForExport(id: string, ownerId: string) {
    this.consumeForcedError("key_pairs", "select");
    const row = this.rows("key_pairs").find((r) => r.id === id && r.owner_id === ownerId);
    if (!row) return null;
    return { public_key: row.public_key, name: row.name };
  }

  async findPrivateKeyForExport(id: string, ownerId: string) {
    this.consumeForcedError("key_pairs", "select");
    const row = this.rows("key_pairs").find((r) => r.id === id && r.owner_id === ownerId);
    if (!row) return null;
    return { private_key: row.private_key ?? null, name: row.name };
  }

  async qrPayloadExists(secureId: string): Promise<boolean> {
    this.consumeForcedError("qr_payloads", "select");
    return this.rows("qr_payloads").some((r) => r.secure_id === secureId);
  }

  async insertVerificationToken(input: VerificationTokenInsert): Promise<void> {
    this.consumeForcedError("verification_tokens", "insert");
    this.table("verification_tokens").push({
      id: randomUUID(),
      secure_id: input.secure_id,
      token_hash: input.token_hash,
      expires_at: input.expires_at,
      consumed_at: null,
      source_ip: "",
      source_fingerprint: input.source_fingerprint,
      created_at: new Date().toISOString(),
    });
  }

  async findQrPayload(secureId: string): Promise<QRPayloadRow | null> {
    this.consumeForcedError("qr_payloads", "select");
    const row = this.rows("qr_payloads").find((r) => r.secure_id === secureId);
    return (row as QRPayloadRow | undefined) ?? null;
  }

  async findPublicKeyByKeyPairId(keyPairId: string): Promise<string | null> {
    this.consumeForcedError("key_pairs", "select");
    const row = this.rows("key_pairs").find((r) => r.id === keyPairId);
    return row?.public_key ?? null;
  }

  async consumeVerificationToken(secureId: string, tokenHash: string, nowIso: string): Promise<boolean> {
    const row = this.rows("verification_tokens").find(
      (r) =>
        r.secure_id === secureId &&
        r.token_hash === tokenHash &&
        (r.consumed_at ?? null) === null &&
        String(r.expires_at) > nowIso,
    );
    if (!row) return false;
    row.consumed_at = nowIso;
    return true;
  }

  async recordQrScan(secureId: string, sourceFingerprint: string): Promise<ScanRiskRow | null> {
    const handler = this.rpcHandlers.get("record_qr_scan");
    if (handler) {
      const result = await handler({ p_secure_id: secureId, p_source_fingerprint: sourceFingerprint });
      if (result.error) throw result.error;
      const row = Array.isArray(result.data) ? result.data[0] : result.data;
      return (row as ScanRiskRow | undefined) ?? null;
    }

    const key = `record_qr_scan:${secureId}`;
    const count = (this.counters.get(key) ?? 0) + 1;
    this.counters.set(key, count);
    this.table("scan_logs").push({
      id: this.table("scan_logs").length + 1,
      secure_id: secureId,
      scanned_at: new Date().toISOString(),
      source_ip: "",
      source_fingerprint: sourceFingerprint,
    });
    return {
      scan_count: count,
      unique_source_count: 1,
      clone_risk_score: 0,
      clone_risk_level: "low",
      cloning_suspected: false,
    };
  }

  async findOwnedQrPayload(secureId: string, ownerId: string): Promise<boolean> {
    this.consumeForcedError("qr_payloads", "select");
    return this.rows("qr_payloads").some(
      (r) => r.secure_id === secureId && r.owner_id === ownerId,
    );
  }

  async listScanLogs(secureId: string): Promise<ScanLog[]> {
    this.consumeForcedError("scan_logs", "select");
    return this.rows("scan_logs")
      .filter((r) => r.secure_id === secureId)
      .sort((a, b) => String(b.scanned_at).localeCompare(String(a.scanned_at)))
      .map((r) => ({
        id: Number(r.id),
        secure_id: r.secure_id,
        scanned_at: String(r.scanned_at),
        source_ip: r.source_ip ?? "",
        source_fingerprint: r.source_fingerprint ?? "",
      }));
  }
}
