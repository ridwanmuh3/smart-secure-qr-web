import { getDatabase } from "~~/server/utils/db";
import { registerUser } from "~~/server/services/auth";
import { checkAuthRateLimit, setSessionCookie } from "~~/server/utils/auth";
import { normalizeScanSource } from "~~/server/utils/security";
import { ok, getClientIP } from "~~/server/utils/response";

/** Register a new user account and set an HttpOnly session cookie. */
export default defineEventHandler(async (event) => {
  const source = normalizeScanSource(getClientIP(event));
  checkAuthRateLimit(`register:${source}`);

  const body = await readBody(event);
  const name = String(body?.name ?? "");
  const email = String(body?.email ?? "");
  const password = String(body?.password ?? "");

  const session = await registerUser(getDatabase(), { name, email, password });
  setSessionCookie(event, session.rawToken, session.ttlSeconds);
  return ok({ user: session.user });
});
