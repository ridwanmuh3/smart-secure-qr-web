import { isValidUuid, parseSecureId } from "~~/server/utils/security";
import { getSupabaseClient } from "~~/server/utils/supabase";
import { verifySecureId } from "~~/server/services/verification";

/** Handle direct verification requests that submit secure_id and one-time token. */
export default defineEventHandler(async (event) => {
  const body = await readBody(event);
  let secureId = body?.secure_id?.trim() || "";
  let token = body?.token?.trim() || "";

  // Try parse secure_id + token when a full URL is provided.
  try {
    if (secureId.startsWith("http://") || secureId.startsWith("https://")) {
      const parsed = new URL(secureId);
      token = token || parsed.searchParams.get("token") || "";
    }
  } catch {}

  // Parse secure_id from URL format: /verify/UUID, /r/UUID, or full URL
  secureId = parseSecureId(secureId);

  if (!secureId || !isValidUuid(secureId)) return fail("secure_id is invalid");

  const sourceIP = getClientIP(event);
  return await verifySecureId(getSupabaseClient(), secureId, sourceIP, { token });
});
