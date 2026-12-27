import { neon, type NeonQueryFunction } from "@neondatabase/serverless";
import { createError } from "h3";
import type {
  CloneRiskLevel,
  KeyPairRow,
  QRPayloadRow,
  ScanLog,
} from "#shared/types";

type Sql = NeonQueryFunction<false, false>;

export interface DatabaseEnv {
  [key: string]: string | undefined;
}

export interface SigningKeyRow {
  public_key: string;
  private_key: string | null;
  fingerprint: string;
}

export interface KeyPairListRow {
  id: string;
  name: string;
  fingerprint: string;
  is_default: boolean;
  private_key: string | null;
  created_at: string;
  revoked_at: string | null;
}

export interface NewKeyPairInput {
  name: string;
  public_key: string;
  private_key: string | null;
  fingerprint: string;
  owner_id: string;
  rotated_at: string;
}

export interface KeyPairMeta {
  id: string;
  name: string;
  fingerprint: string;
  is_default: boolean;
  created_at: string;
}

export interface QrPayloadInsert {
  secure_id: string;
  document_hash: string;
  file_name: string;
  file_size: number;
  encrypted_payload: string;
  outer_signature: string;
  timestamp: number;
  key_pair_id: string;
  public_key: string;
  public_key_fingerprint: string;
  owner_id: string;
  metadata: string;
  signer_name: string;
  signer_role: string;
  organization_name: string;
  signer_email: string;
  valid_from: string;
  valid_until: string;
}

export interface VerificationTokenInsert {
  secure_id: string;
  token_hash: string;
  expires_at: string;
  source_fingerprint: string;
}

export interface ScanRiskRow {
  scan_count: number;
  unique_source_count: number;
  clone_risk_score: number;
  clone_risk_level: CloneRiskLevel;
  cloning_suspected: boolean;
}

export interface Database {
  findActiveSigningKey(keyPairId: string, ownerId: string): Promise<SigningKeyRow | null>;
  insertQrPayload(payload: QrPayloadInsert): Promise<void>;

  listKeyPairs(ownerId: string): Promise<KeyPairListRow[]>;
  createKeyWithRotation(input: NewKeyPairInput): Promise<KeyPairMeta>;
  findKeyForRemove(id: string, ownerId: string): Promise<{ id: string; revoked_at: string | null } | null>;
  deleteRevokedKey(id: string, ownerId: string): Promise<{ id: string } | null>;
  revokeKey(id: string, ownerId: string, revokedAt: string): Promise<{ id: string } | null>;
  setDefaultKey(id: string, ownerId: string): Promise<void>;
  findPublicKeyForExport(id: string, ownerId: string): Promise<{ public_key: string; name: string } | null>;
  findPrivateKeyForExport(id: string, ownerId: string): Promise<{ private_key: string | null; name: string } | null>;

  qrPayloadExists(secureId: string): Promise<boolean>;
  insertVerificationToken(input: VerificationTokenInsert): Promise<void>;

  findQrPayload(secureId: string): Promise<QRPayloadRow | null>;
  findPublicKeyByKeyPairId(keyPairId: string): Promise<string | null>;
  consumeVerificationToken(secureId: string, tokenHash: string, nowIso: string): Promise<boolean>;
  recordQrScan(secureId: string, sourceFingerprint: string): Promise<ScanRiskRow | null>;

  findOwnedQrPayload(secureId: string, ownerId: string): Promise<boolean>;
  listScanLogs(secureId: string): Promise<ScanLog[]>;
}

/** Resolve the server-side Neon connection string. */
export function resolveDatabaseUrl(env: DatabaseEnv = process.env): string {
  return (env.DATABASE_URL || env.DATABASE_URL_UNPOOLED || "").trim();
}

function iso(value: unknown): string {
  if (value instanceof Date) return value.toISOString();
  return String(value ?? "");
}

function nullableIso(value: unknown): string | null {
  return value == null ? null : iso(value);
}

class NeonDatabase implements Database {
  constructor(private readonly sql: Sql) {}

  async findActiveSigningKey(keyPairId: string, ownerId: string): Promise<SigningKeyRow | null> {
    const rows = await this.sql.query(
      `SELECT public_key, private_key, fingerprint
       FROM key_pairs
       WHERE id = $1 AND owner_id = $2 AND revoked_at IS NULL
       LIMIT 1`,
      [keyPairId, ownerId],
    );
    const row = rows[0] as SigningKeyRow | undefined;
    return row ?? null;
  }

  async insertQrPayload(payload: QrPayloadInsert): Promise<void> {
    await this.sql.query(
      `INSERT INTO qr_payloads (
         secure_id, document_hash, file_name, file_size,
         encrypted_payload, outer_signature, timestamp, key_pair_id,
         public_key, public_key_fingerprint, owner_id, metadata,
         signer_name, signer_role, organization_name, signer_email,
         valid_from, valid_until
       ) VALUES (
         $1, $2, $3, $4, $5, $6, $7, $8,
         $9, $10, $11, $12, $13, $14, $15, $16, $17, $18
       )`,
      [
        payload.secure_id,
        payload.document_hash,
        payload.file_name,
        payload.file_size,
        payload.encrypted_payload,
        payload.outer_signature,
        payload.timestamp,
        payload.key_pair_id,
        payload.public_key,
        payload.public_key_fingerprint,
        payload.owner_id,
        payload.metadata,
        payload.signer_name,
        payload.signer_role,
        payload.organization_name,
        payload.signer_email,
        payload.valid_from,
        payload.valid_until,
      ],
    );
  }

  async listKeyPairs(ownerId: string): Promise<KeyPairListRow[]> {
    const rows = await this.sql.query(
      `SELECT id, name, fingerprint, is_default, private_key, created_at, revoked_at
       FROM key_pairs
       WHERE owner_id = $1
       ORDER BY created_at DESC`,
      [ownerId],
    );
    return rows.map((row: any) => ({
      id: row.id,
      name: row.name,
      fingerprint: row.fingerprint,
      is_default: row.is_default,
      private_key: row.private_key,
      created_at: iso(row.created_at),
      revoked_at: nullableIso(row.revoked_at),
    }));
  }

  async createKeyWithRotation(input: NewKeyPairInput): Promise<KeyPairMeta> {
    const results = await this.sql.transaction((txn) => [
      txn.query(
        `UPDATE key_pairs
         SET revoked_at = $2, is_default = FALSE, revoked_reason = 'rotated'
         WHERE owner_id = $1 AND revoked_at IS NULL`,
        [input.owner_id, input.rotated_at],
      ),
      txn.query(
        `INSERT INTO key_pairs (name, public_key, private_key, fingerprint, owner_id, is_default)
         VALUES ($1, $2, $3, $4, $5, TRUE)
         RETURNING id, name, fingerprint, is_default, created_at`,
        [
          input.name,
          input.public_key,
          input.private_key,
          input.fingerprint,
          input.owner_id,
        ],
      ),
    ]);
    const insertedRows = results[1] as any[];
    const row = insertedRows?.[0];
    if (!row) throw new Error("Key pair insert returned no row");
    return {
      id: row.id,
      name: row.name,
      fingerprint: row.fingerprint,
      is_default: row.is_default,
      created_at: iso(row.created_at),
    };
  }

  async findKeyForRemove(id: string, ownerId: string) {
    const rows = await this.sql.query(
      `SELECT id, revoked_at FROM key_pairs WHERE id = $1 AND owner_id = $2 LIMIT 1`,
      [id, ownerId],
    );
    const row = rows[0] as any;
    if (!row) return null;
    return { id: row.id as string, revoked_at: nullableIso(row.revoked_at) };
  }

  async deleteRevokedKey(id: string, ownerId: string): Promise<{ id: string } | null> {
    const rows = await this.sql.query(
      `DELETE FROM key_pairs
       WHERE id = $1 AND owner_id = $2 AND revoked_at IS NOT NULL
       RETURNING id`,
      [id, ownerId],
    );
    const row = rows[0] as { id: string } | undefined;
    return row ?? null;
  }

  async revokeKey(id: string, ownerId: string, revokedAt: string): Promise<{ id: string } | null> {
    const rows = await this.sql.query(
      `UPDATE key_pairs
       SET revoked_at = $3, is_default = FALSE, revoked_reason = 'revoked'
       WHERE id = $1 AND owner_id = $2 AND revoked_at IS NULL
       RETURNING id`,
      [id, ownerId, revokedAt],
    );
    const row = rows[0] as { id: string } | undefined;
    return row ?? null;
  }

  async setDefaultKey(id: string, ownerId: string): Promise<void> {
    await this.sql.transaction((txn) => [
      txn.query(
        `UPDATE key_pairs SET is_default = FALSE
         WHERE owner_id = $1 AND revoked_at IS NULL`,
        [ownerId],
      ),
      txn.query(
        `UPDATE key_pairs SET is_default = TRUE
         WHERE id = $2 AND owner_id = $1 AND revoked_at IS NULL`,
        [ownerId, id],
      ),
    ]);
  }

  async findPublicKeyForExport(id: string, ownerId: string) {
    const rows = await this.sql.query(
      `SELECT public_key, name FROM key_pairs WHERE id = $1 AND owner_id = $2 LIMIT 1`,
      [id, ownerId],
    );
    const row = rows[0] as { public_key: string; name: string } | undefined;
    return row ?? null;
  }

  async findPrivateKeyForExport(id: string, ownerId: string) {
    const rows = await this.sql.query(
      `SELECT private_key, name FROM key_pairs WHERE id = $1 AND owner_id = $2 LIMIT 1`,
      [id, ownerId],
    );
    const row = rows[0] as { private_key: string | null; name: string } | undefined;
    return row ?? null;
  }

  async qrPayloadExists(secureId: string): Promise<boolean> {
    const rows = await this.sql.query(
      `SELECT 1 FROM qr_payloads WHERE secure_id = $1 LIMIT 1`,
      [secureId],
    );
    return rows.length > 0;
  }

  async insertVerificationToken(input: VerificationTokenInsert): Promise<void> {
    await this.sql.query(
      `INSERT INTO verification_tokens (secure_id, token_hash, expires_at, source_ip, source_fingerprint)
       VALUES ($1, $2, $3, '', $4)`,
      [input.secure_id, input.token_hash, input.expires_at, input.source_fingerprint],
    );
  }

  async findQrPayload(secureId: string): Promise<QRPayloadRow | null> {
    const rows = await this.sql.query(
      `SELECT
         secure_id, document_hash, file_name, file_size,
         encrypted_payload, outer_signature, timestamp, key_pair_id,
         public_key, metadata, signer_name, signer_role,
         organization_name, signer_email, valid_from, valid_until,
         created_at
       FROM qr_payloads
       WHERE secure_id = $1
       LIMIT 1`,
      [secureId],
    );
    const row = rows[0] as any;
    if (!row) return null;
    return {
      secure_id: row.secure_id,
      document_hash: row.document_hash,
      file_name: row.file_name,
      file_size: Number(row.file_size),
      encrypted_payload: row.encrypted_payload,
      outer_signature: row.outer_signature,
      timestamp: Number(row.timestamp),
      key_pair_id: row.key_pair_id ?? null,
      public_key: row.public_key ?? null,
      metadata: row.metadata ?? "",
      signer_name: row.signer_name ?? "",
      signer_role: row.signer_role ?? "",
      organization_name: row.organization_name ?? "",
      signer_email: row.signer_email ?? "",
      valid_from: iso(row.valid_from),
      valid_until: iso(row.valid_until),
      created_at: iso(row.created_at),
    };
  }

  async findPublicKeyByKeyPairId(keyPairId: string): Promise<string | null> {
    const rows = await this.sql.query(
      `SELECT public_key FROM key_pairs WHERE id = $1 LIMIT 1`,
      [keyPairId],
    );
    const row = rows[0] as { public_key: string | null } | undefined;
    return row?.public_key ?? null;
  }

  async consumeVerificationToken(secureId: string, tokenHash: string, nowIso: string): Promise<boolean> {
    const rows = await this.sql.query(
      `UPDATE verification_tokens
       SET consumed_at = $3
       WHERE secure_id = $1
         AND token_hash = $2
         AND consumed_at IS NULL
         AND expires_at > $3
       RETURNING id`,
      [secureId, tokenHash, nowIso],
    );
    return rows.length > 0;
  }

  async recordQrScan(secureId: string, sourceFingerprint: string): Promise<ScanRiskRow | null> {
    const rows = await this.sql.query(
      `SELECT scan_count, unique_source_count, clone_risk_score,
              clone_risk_level, cloning_suspected
       FROM public.record_qr_scan($1, $2)`,
      [secureId, sourceFingerprint],
    );
    const row = rows[0] as any;
    if (!row) return null;
    return {
      scan_count: Number(row.scan_count),
      unique_source_count: Number(row.unique_source_count),
      clone_risk_score: Number(row.clone_risk_score),
      clone_risk_level: row.clone_risk_level as CloneRiskLevel,
      cloning_suspected: Boolean(row.cloning_suspected),
    };
  }

  async findOwnedQrPayload(secureId: string, ownerId: string): Promise<boolean> {
    const rows = await this.sql.query(
      `SELECT 1 FROM qr_payloads WHERE secure_id = $1 AND owner_id = $2 LIMIT 1`,
      [secureId, ownerId],
    );
    return rows.length > 0;
  }

  async listScanLogs(secureId: string): Promise<ScanLog[]> {
    const rows = await this.sql.query(
      `SELECT id, secure_id, scanned_at, source_ip, source_fingerprint
       FROM scan_logs
       WHERE secure_id = $1
       ORDER BY scanned_at DESC`,
      [secureId],
    );
    return rows.map((row: any) => ({
      id: Number(row.id),
      secure_id: row.secure_id,
      scanned_at: iso(row.scanned_at),
      source_ip: row.source_ip ?? "",
      source_fingerprint: row.source_fingerprint ?? "",
    }));
  }
}

let database: Database | null = null;

/** Return the shared Neon-backed database access layer. */
export function getDatabase(): Database {
  if (database) return database;

  const url = resolveDatabaseUrl();
  if (!url) {
    throw createError({
      statusCode: 503,
      statusMessage: "Missing DATABASE_URL (run `neon deploy` or set it in the environment)",
    });
  }

  database = new NeonDatabase(neon(url));
  return database;
}

/** Clear the cached database client (tests only). */
export function resetDatabase(): void {
  database = null;
}
