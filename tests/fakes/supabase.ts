import { randomUUID } from "node:crypto";
import type { SupabaseClient } from "@supabase/supabase-js";

/**
 * Minimal in-memory stand-in for the Supabase JS client, covering exactly
 * the query-builder surface the server code uses (.from/.select/.eq/.is/
 * .not/.gt/.order/.insert/.update/.delete/.single/.maybeSingle, plus .rpc).
 * Not a PostgREST reimplementation — just enough to exercise real service
 * logic against realistic row shapes without a network dependency.
 */

type Row = Record<string, any>;
type Filter = (row: Row) => boolean;

export interface FakeQueryResult {
  data: any;
  error: { code?: string; message: string; details?: string; hint?: string } | null;
}

type RpcHandler = (params: Record<string, any>) => FakeQueryResult | Promise<FakeQueryResult>;

export class FakeSupabaseDB {
  tables: Record<string, Row[]> = {
    qr_payloads: [],
    key_pairs: [],
    verification_tokens: [],
  };

  private rpcHandlers = new Map<string, RpcHandler>();
  private forcedErrors = new Map<string, FakeQueryResult["error"][]>();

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
   * Make the next matching operation on a table return a database error
   * (test error paths). Calling this multiple times for the same table +
   * operation queues errors in order, one per consuming call.
   */
  forceNextError(
    table: string,
    operation: "select" | "insert" | "update" | "delete",
    error: FakeQueryResult["error"] = { code: "XX000", message: "forced test error" },
  ) {
    const key = `${table}:${operation}`;
    const queue = this.forcedErrors.get(key) ?? [];
    queue.push(error);
    this.forcedErrors.set(key, queue);
  }

  /** @internal consumed by FakeQueryBuilder */
  consumeForcedError(table: string, operation: string): FakeQueryResult["error"] | undefined {
    const key = `${table}:${operation}`;
    const queue = this.forcedErrors.get(key);
    return queue?.shift();
  }

  private table(name: string): Row[] {
    if (!this.tables[name]) this.tables[name] = [];
    return this.tables[name]!;
  }

  rpc(name: string, params: Record<string, any> = {}): Promise<FakeQueryResult> {
    const handler = this.rpcHandlers.get(name);
    if (handler) return Promise.resolve(handler(params));

    if (name === "record_qr_scan") {
      // Default: low-risk, incrementing scan counter — matches the shape
      // record_qr_scan() returns, without simulating the real decay math.
      const key = `record_qr_scan:${params.p_secure_id}`;
      const count = ((this as any)._counters ??= new Map()).get(key) ?? 0;
      const next = count + 1;
      (this as any)._counters.set(key, next);
      return Promise.resolve({
        data: [
          {
            scan_count: next,
            unique_source_count: 1,
            clone_risk_score: 0,
            clone_risk_level: "low",
            cloning_suspected: false,
          },
        ],
        error: null,
      });
    }

    return Promise.resolve({ data: null, error: { message: `Unhandled RPC: ${name}` } });
  }

  from(name: string) {
    return new FakeQueryBuilder(this.table(name), name, this);
  }

  /** Build a client shaped enough to satisfy the SupabaseClient type at call sites. */
  asClient(): SupabaseClient {
    return this as unknown as SupabaseClient;
  }
}

class FakeQueryBuilder implements PromiseLike<FakeQueryResult> {
  private operation: "select" | "insert" | "update" | "delete" = "select";
  private filters: Filter[] = [];
  private payload: Row | null = null;
  private singleMode: "single" | "maybeSingle" | null = null;
  private orderBy: { column: string; ascending: boolean } | null = null;

  constructor(
    private rows: Row[],
    private tableName: string,
    private db: FakeSupabaseDB,
  ) {}

  select(_columns?: string) {
    return this;
  }

  insert(payload: Row) {
    this.operation = "insert";
    this.payload = payload;
    return this;
  }

  update(payload: Row) {
    this.operation = "update";
    this.payload = payload;
    return this;
  }

  delete() {
    this.operation = "delete";
    return this;
  }

  eq(column: string, value: any) {
    this.filters.push((row) => row[column] === value);
    return this;
  }

  is(column: string, value: null) {
    this.filters.push((row) => (row[column] ?? null) === value);
    return this;
  }

  not(column: string, _operator: "is", value: null) {
    this.filters.push((row) => (row[column] ?? null) !== value);
    return this;
  }

  gt(column: string, value: any) {
    this.filters.push((row) => row[column] > value);
    return this;
  }

  order(column: string, opts?: { ascending?: boolean }) {
    this.orderBy = { column, ascending: opts?.ascending ?? true };
    return this;
  }

  single() {
    this.singleMode = "single";
    return this;
  }

  maybeSingle() {
    this.singleMode = "maybeSingle";
    return this;
  }

  then<TResult1 = FakeQueryResult, TResult2 = never>(
    onfulfilled?: ((value: FakeQueryResult) => TResult1 | PromiseLike<TResult1>) | null,
    onrejected?: ((reason: any) => TResult2 | PromiseLike<TResult2>) | null,
  ): PromiseLike<TResult1 | TResult2> {
    return this.execute().then(onfulfilled, onrejected);
  }

  private matchAll(): Row[] {
    let matched = this.rows.filter((row) => this.filters.every((f) => f(row)));
    if (this.orderBy) {
      const { column, ascending } = this.orderBy;
      matched = [...matched].sort((a, b) => {
        if (a[column] === b[column]) return 0;
        const cmp = a[column] < b[column] ? -1 : 1;
        return ascending ? cmp : -cmp;
      });
    }
    return matched;
  }

  private async execute(): Promise<FakeQueryResult> {
    const forcedError = this.db.consumeForcedError(this.tableName, this.operation);
    if (forcedError) {
      return { data: null, error: forcedError };
    }

    let matched: Row[];

    if (this.operation === "insert") {
      const inserted: Row = {
        id: randomUUID(),
        created_at: new Date().toISOString(),
        revoked_at: null,
        is_default: false,
        ...this.payload,
      };
      this.rows.push(inserted);
      matched = [inserted];
    } else if (this.operation === "update") {
      matched = this.matchAll();
      for (const row of matched) Object.assign(row, this.payload);
    } else if (this.operation === "delete") {
      matched = this.matchAll();
      for (const row of matched) {
        const idx = this.rows.indexOf(row);
        if (idx >= 0) this.rows.splice(idx, 1);
      }
    } else {
      matched = this.matchAll();
    }

    return this.project(matched);
  }

  private project(matched: Row[]): FakeQueryResult {
    if (this.singleMode === "single") {
      if (matched.length === 0) {
        return {
          data: null,
          error: { code: "PGRST116", message: "The result contains 0 rows" },
        };
      }
      return { data: matched[0], error: null };
    }
    if (this.singleMode === "maybeSingle") {
      return { data: matched[0] ?? null, error: null };
    }
    return { data: matched, error: null };
  }
}
