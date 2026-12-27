import { createKey } from "~~/server/services/keys";
import { requireAuthUser } from "~~/server/services/auth";
import { getDatabase } from "~~/server/utils/db";

/** Handle key creation by rotating active key and storing a new P-256 pair. */
export default defineEventHandler(async (event) => {
  const user = await requireAuthUser(event);
  const body = await readBody(event);
  const name = body?.name?.trim();
  if (!name) return fail("Key name is required");
  if (name.length > 80) return fail("Key name too long (max 80 chars)", 422);

  return createKey(getDatabase(), name, user.id);
});
