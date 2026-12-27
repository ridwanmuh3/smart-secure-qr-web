import { getDatabase } from "~~/server/utils/db";
import { loginDemoUser } from "~~/server/services/auth";
import { checkAuthRateLimit, setSessionCookie } from "~~/server/utils/auth";
import { normalizeScanSource } from "~~/server/utils/security";
import { ok, getClientIP } from "~~/server/utils/response";

/** One-click demo sign-in using the preconfigured test researcher account. */
export default defineEventHandler(async (event) => {
  const source = normalizeScanSource(getClientIP(event));
  checkAuthRateLimit(`demo:${source}`);

  const session = await loginDemoUser(getDatabase());
  setSessionCookie(event, session.rawToken, session.ttlSeconds);
  return ok({ user: session.user });
});
