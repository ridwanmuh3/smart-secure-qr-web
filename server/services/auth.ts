import type { H3Event } from "h3";
import type { Database } from "~~/server/utils/db";
import type { AuthUser } from "#shared/types";
import { getDatabase } from "~~/server/utils/db";
import { generateKeyPair, computeFingerprint } from "~~/server/utils/crypto";
import { failDatabase } from "~~/server/utils/database";
import { fail } from "~~/server/utils/response";
import {
  DEMO_USER_ID,
  getDemoCredentials,
  normalizeEmail,
  validateAuthEmail,
  validateAuthName,
  validateAuthPassword,
  hashPassword,
  verifyPassword,
  createSessionToken,
  hashSessionToken,
  getSessionTtlSeconds,
  readSessionCookie,
} from "~~/server/utils/auth";

export interface AuthSessionResult {
  user: AuthUser;
  rawToken: string;
  ttlSeconds: number;
}

/** Provision a clean dedicated P-256 signing key for the demo account on first use. */
async function ensureDemoSigningKey(db: Database): Promise<void> {
  const existingKeys = await db.listKeyPairs(DEMO_USER_ID);
  if (existingKeys.length > 0) return;

  const keys = await generateKeyPair();
  const fingerprint = computeFingerprint(keys.publicKeyB64);
  try {
    await db.createKeyWithRotation({
      name: "Demo Signing Key (P-256)",
      public_key: keys.publicKeyB64,
      private_key: keys.privateKeyB64,
      fingerprint,
      owner_id: DEMO_USER_ID,
      rotated_at: new Date().toISOString(),
    });
  } catch (error: any) {
    // Ignore concurrent first-login race if another request already created the active demo key.
    if (error?.code !== "23505") throw error;
  }
}

/** Ensure the built-in demo user and its dedicated signing key exist in Postgres. */
export async function ensureDemoUser(db: Database): Promise<AuthUser> {
  const demo = getDemoCredentials();
  try {
    const existing = await db.findUserById(DEMO_USER_ID);
    let user: AuthUser;
    if (existing && existing.email === demo.email && (await verifyPassword(demo.password, existing.password_hash))) {
      user = {
        id: existing.id,
        email: existing.email,
        name: existing.name,
        is_demo: true,
        created_at: existing.created_at,
      };
    } else {
      const passwordHash = await hashPassword(demo.password);
      user = await db.upsertDemoUser({
        id: DEMO_USER_ID,
        email: demo.email,
        name: demo.name,
        password_hash: passwordHash,
        is_demo: true,
      });
    }

    await ensureDemoSigningKey(db);
    return user;
  } catch (error: any) {
    return failDatabase(error, "initialize demo user");
  }
}

async function issueUserSession(db: Database, user: AuthUser): Promise<AuthSessionResult> {
  const { rawToken, tokenHash } = createSessionToken();
  const ttlSeconds = getSessionTtlSeconds();
  const expiresAt = new Date(Date.now() + ttlSeconds * 1000).toISOString();

  try {
    await db.insertUserSession({
      user_id: user.id,
      token_hash: tokenHash,
      expires_at: expiresAt,
    });
  } catch (error: any) {
    return failDatabase(error, "create session");
  }

  return { user, rawToken, ttlSeconds };
}

/** Register a new standard user account and open an authenticated session. */
export async function registerUser(
  db: Database,
  input: { name: string; email: string; password: string },
): Promise<AuthSessionResult> {
  const nameErr = validateAuthName(input.name);
  if (nameErr) return fail(nameErr, 422);

  const emailErr = validateAuthEmail(input.email);
  if (emailErr) return fail(emailErr, 422);

  const passErr = validateAuthPassword(input.password);
  if (passErr) return fail(passErr, 422);

  const email = normalizeEmail(input.email);
  const demo = getDemoCredentials();
  if (email === demo.email) {
    return fail("This email is reserved for the demo account", 409);
  }

  const passwordHash = await hashPassword(input.password);
  let user: AuthUser;
  try {
    user = await db.createUser({
      email,
      name: input.name.trim(),
      password_hash: passwordHash,
      is_demo: false,
    });
  } catch (error: any) {
    if (error?.code === "23505") {
      return fail("An account with this email already exists", 409);
    }
    return failDatabase(error, "register account");
  }

  return issueUserSession(db, user);
}

/** Authenticate an existing user (or demo credentials) and open a session. */
export async function loginUser(
  db: Database,
  input: { email: string; password: string },
): Promise<AuthSessionResult> {
  const emailErr = validateAuthEmail(input.email);
  if (emailErr) return fail(emailErr, 422);

  const passErr = validateAuthPassword(input.password);
  if (passErr) return fail(passErr, 422);

  const email = normalizeEmail(input.email);
  const demo = getDemoCredentials();
  if (email === demo.email) {
    await ensureDemoUser(db);
  }

  let record;
  try {
    record = await db.findUserByEmail(email);
  } catch (error: any) {
    return failDatabase(error, "sign in");
  }

  if (!record || !(await verifyPassword(input.password, record.password_hash))) {
    return fail("Invalid email or password", 401);
  }

  return issueUserSession(db, {
    id: record.id,
    email: record.email,
    name: record.name,
    is_demo: record.is_demo,
    created_at: record.created_at,
  });
}

/** One-click demo login that lazily provisions the demo user and opens a session. */
export async function loginDemoUser(db: Database): Promise<AuthSessionResult> {
  const demoUser = await ensureDemoUser(db);
  return issueUserSession(db, demoUser);
}

/** Resolve an active authenticated user from a raw session cookie token. */
export async function resolveSessionUser(
  db: Database,
  rawToken: string | null,
): Promise<AuthUser | null> {
  if (!rawToken) return null;
  const tokenHash = hashSessionToken(rawToken);
  try {
    return await db.findActiveSessionUser(tokenHash, new Date().toISOString());
  } catch {
    return null;
  }
}

/** Revoke a session token in Postgres on logout. */
export async function logoutSession(db: Database, rawToken: string | null): Promise<void> {
  if (!rawToken) return;
  const tokenHash = hashSessionToken(rawToken);
  try {
    await db.revokeUserSession(tokenHash, new Date().toISOString());
  } catch {
    // Clearing the cookie still signs out the client even if cleanup fails.
  }
}

/** Require an authenticated session on protected API handlers; throws 401 when missing/invalid. */
export async function requireAuthUser(
  event: H3Event,
  db?: Database,
): Promise<AuthUser> {
  const rawToken = readSessionCookie(event);
  if (!rawToken) {
    return fail("Authentication required", 401);
  }

  const user = await resolveSessionUser(db ?? getDatabase(), rawToken);
  if (!user) {
    return fail("Session expired or invalid. Please sign in again.", 401);
  }

  return user;
}
