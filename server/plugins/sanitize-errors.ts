import { containsSensitiveErrorDetail } from "#shared/utils/error-message";

/**
 * Nitro plugin that sanitizes unhandled/unexpected server error responses
 * so stack traces, SQL errors, file paths, or infrastructure details are never
 * exposed to HTTP clients.
 */
export default defineNitroPlugin((nitroApp) => {
  nitroApp.hooks.hook("error", (error: any) => {
    if (!error) return;
    const statusCode = Number(error.statusCode || 500);

    // Strip stack trace from client-serialized error object
    if ("stack" in error && process.env.NODE_ENV === "production") {
      error.stack = undefined;
    }

    const rawMessage = String(error.statusMessage || error.message || "");
    if (statusCode >= 500 || containsSensitiveErrorDetail(rawMessage)) {
      const safeMessage =
        statusCode === 503
          ? "Service temporarily unavailable. Please try again shortly."
          : statusCode >= 500
            ? "An unexpected error occurred. Please try again."
            : "Invalid request.";
      error.statusMessage = safeMessage;
      error.message = safeMessage;
      error.data = undefined;
    }
  });
});
