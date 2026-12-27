import type { ApiResponse, AuthUser } from "#shared/types";

interface DemoAccountInfo {
  email: string;
  password: string;
  name: string;
}

interface MePayload {
  user: AuthUser | null;
  demoAccount: DemoAccountInfo;
}

/** Share authenticated user session and auth actions across pages and layout. */
export function useAuth() {
  const user = useState<AuthUser | null>("auth:user", () => null);
  const demoAccount = useState<DemoAccountInfo | null>("auth:demo", () => null);
  const isLoaded = useState<boolean>("auth:loaded", () => false);
  const isLoading = ref(false);
  const error = ref("");

  function extractError(e: any, fallback: string): string {
    return (
      e?.data?.statusMessage ||
      e?.data?.message ||
      e?.statusMessage ||
      e?.message ||
      fallback
    );
  }

  /** Fetch current session state from the server. */
  async function fetchMe(force = false): Promise<AuthUser | null> {
    if (isLoaded.value && !force) return user.value;
    try {
      const headers = import.meta.server ? useRequestHeaders(["cookie"]) : undefined;
      const res = await $fetch<ApiResponse<MePayload>>("/api/auth/me", { headers });
      user.value = res.data.user;
      demoAccount.value = res.data.demoAccount;
    } catch {
      user.value = null;
    } finally {
      isLoaded.value = true;
    }
    return user.value;
  }

  /** Sign in with email and password. */
  async function login(email: string, password: string): Promise<boolean> {
    isLoading.value = true;
    error.value = "";
    try {
      const res = await $fetch<ApiResponse<{ user: AuthUser }>>("/api/auth/login", {
        method: "POST",
        body: { email, password },
      });
      user.value = res.data.user;
      isLoaded.value = true;
      return true;
    } catch (e: any) {
      error.value = extractError(e, "Failed to sign in. Check your credentials and try again.");
      return false;
    } finally {
      isLoading.value = false;
    }
  }

  /** Register a new user account and sign in immediately. */
  async function register(name: string, email: string, password: string): Promise<boolean> {
    isLoading.value = true;
    error.value = "";
    try {
      const res = await $fetch<ApiResponse<{ user: AuthUser }>>("/api/auth/register", {
        method: "POST",
        body: { name, email, password },
      });
      user.value = res.data.user;
      isLoaded.value = true;
      return true;
    } catch (e: any) {
      error.value = extractError(e, "Failed to create account. Check your inputs and try again.");
      return false;
    } finally {
      isLoading.value = false;
    }
  }

  /** Sign in with one click using the built-in test demo researcher account. */
  async function loginDemo(): Promise<boolean> {
    isLoading.value = true;
    error.value = "";
    try {
      const res = await $fetch<ApiResponse<{ user: AuthUser }>>("/api/auth/demo", {
        method: "POST",
      });
      user.value = res.data.user;
      isLoaded.value = true;
      return true;
    } catch (e: any) {
      error.value = extractError(e, "Failed to open demo session. Ensure database migrations are applied.");
      return false;
    } finally {
      isLoading.value = false;
    }
  }

  /** Revoke current session and redirect to the login page. */
  async function logout(): Promise<void> {
    isLoading.value = true;
    error.value = "";
    try {
      await $fetch("/api/auth/logout", { method: "POST" });
    } catch {
      // Clear local session state regardless of transport failure.
    } finally {
      user.value = null;
      isLoaded.value = true;
      isLoading.value = false;
    }
    await navigateTo("/login");
  }

  return {
    user,
    demoAccount,
    isLoaded,
    isLoading,
    error,
    fetchMe,
    login,
    register,
    loginDemo,
    logout,
  };
}
