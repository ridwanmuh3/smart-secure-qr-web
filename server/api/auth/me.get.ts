import { getDatabase } from "~~/server/utils/db";
import { resolveSessionUser } from "~~/server/services/auth";
import { getDemoCredentials, readSessionCookie } from "~~/server/utils/auth";
import { ok } from "~~/server/utils/response";

/** Return the currently authenticated user (or null) plus demo account credentials for demo UX. */
export default defineEventHandler(async (event) => {
  const rawToken = readSessionCookie(event);
  let user = null;

  if (rawToken) {
    try {
      user = await resolveSessionUser(getDatabase(), rawToken);
    } catch {
      user = null;
    }
  }

  const demo = getDemoCredentials();
  return ok({
    user,
    demoAccount: {
      email: demo.email,
      password: demo.password,
      name: demo.name,
    },
  });
});
