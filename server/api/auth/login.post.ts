import { getDatabase } from "~~/server/utils/db";
import { loginUser } from "~~/server/services/auth";
import { checkAuthRateLimit, setSessionCookie } from "~~/server/utils/auth";
import { normalizeScanSource } from "~~/server/utils/security";
import { ok, getClientIP } from "~~/server/utils/response";

/** Sign in with email and password and set an HttpOnly session cookie. */
export default defineEventHandler(async (event) => {
  const source = normalizeScanSource(getClientIP(event));
  checkAuthRateLimit(`login:${source}`);

  const body = await readBody(event);
  const email = String(body?.email ?? "");
  const password = String(body?.password ?? "");

  const session = await loginUser(getDatabase(), { email, password });
  setSessionCookie(event, session.rawToken, session.ttlSeconds);
  return ok({ user: session.user });
});
