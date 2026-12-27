import { getDatabase } from "~~/server/utils/db";
import { logoutSession } from "~~/server/services/auth";
import { clearSessionCookie, readSessionCookie } from "~~/server/utils/auth";
import { ok } from "~~/server/utils/response";

/** Revoke the current session token and clear the session cookie. */
export default defineEventHandler(async (event) => {
  const rawToken = readSessionCookie(event);
  if (rawToken) {
    try {
      await logoutSession(getDatabase(), rawToken);
    } catch {
      // Always clear cookie even if DB is unreachable.
    }
  }
  clearSessionCookie(event);
  return ok({ signedOut: true });
});
