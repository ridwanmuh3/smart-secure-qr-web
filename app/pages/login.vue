<script setup lang="ts">
import { Icon } from "@iconify/vue";

definePageMeta({
  layout: false,
});

const route = useRoute();
const { user, demoAccount, isLoaded, isLoading, error, fetchMe, login, register, loginDemo } = useAuth();

const mode = ref<"login" | "register">("login");
const name = ref("");
const email = ref("");
const password = ref("");
const localError = ref("");

const safeRedirect = computed(() => {
  const raw = String(route.query.redirect || "/issuer");
  return raw.startsWith("/") && !raw.startsWith("//") ? raw : "/issuer";
});

onMounted(async () => {
  await fetchMe(true);
  if (user.value) {
    await navigateTo(safeRedirect.value, { replace: true });
  }
});

function switchMode(nextMode: "login" | "register") {
  mode.value = nextMode;
  localError.value = "";
  error.value = "";
}

function fillDemoCredentials() {
  if (!demoAccount.value) return;
  mode.value = "login";
  email.value = demoAccount.value.email;
  password.value = demoAccount.value.password;
  localError.value = "";
}

async function handleSubmit() {
  localError.value = "";
  if (mode.value === "register" && !name.value.trim()) {
    localError.value = "Name is required.";
    return;
  }
  if (!email.value.trim()) {
    localError.value = "Email is required.";
    return;
  }
  if (password.value.length < 8) {
    localError.value = "Password must be at least 8 characters.";
    return;
  }

  const ok =
    mode.value === "login"
      ? await login(email.value, password.value)
      : await register(name.value, email.value, password.value);

  if (ok) {
    await navigateTo(safeRedirect.value, { replace: true });
  }
}

async function handleDemoLogin() {
  localError.value = "";
  const ok = await loginDemo();
  if (ok) {
    await navigateTo(safeRedirect.value, { replace: true });
  }
}
</script>

<template>
  <main class="min-h-screen bg-[#f8faf9] flex items-center justify-center p-4">
    <div class="w-full max-w-md space-y-5">
      <!-- Brand Header -->
      <header class="text-center">
        <div class="inline-flex items-center gap-2.5 text-emerald-700 mb-2">
          <div class="w-9 h-9 bg-emerald-100 rounded-lg flex items-center justify-center">
            <Icon icon="lucide:qr-code" class="w-5 h-5" aria-hidden="true" />
          </div>
          <span class="font-bold text-lg tracking-tight text-gray-900">Smart Secure QR System</span>
        </div>
        <h1 class="text-2xl font-bold text-gray-900 tracking-tight">
          {{ mode === "login" ? "Sign in to Issuer Workspace" : "Create Issuer Account" }}
        </h1>
        <p class="text-sm text-gray-500 mt-1">
          Protect signing keys and document issuance with session authentication
        </p>
      </header>

      <!-- Demo Account Quick Access -->
      <section
        aria-labelledby="demo-account-heading"
        class="bg-emerald-50/70 rounded-2xl border border-emerald-200 p-5 space-y-3"
      >
        <div>
          <h2 id="demo-account-heading" class="text-sm font-semibold text-emerald-900">
            Demo Test Account
          </h2>
          <p class="text-xs text-emerald-800 mt-0.5">
            Try issuing QR codes and managing keys immediately without creating an account.
          </p>
        </div>

        <div
          class="bg-white rounded-xl border border-emerald-200/80 px-3.5 py-2.5 text-xs text-gray-700 min-h-14 flex flex-col justify-center space-y-1"
          aria-live="polite"
        >
          <template v-if="demoAccount">
            <div class="flex justify-between gap-2">
              <span class="text-gray-500">Email</span>
              <span class="font-mono text-gray-900 select-all">{{ demoAccount.email }}</span>
            </div>
            <div class="flex justify-between gap-2">
              <span class="text-gray-500">Password</span>
              <span class="font-mono text-gray-900 select-all">{{ demoAccount.password }}</span>
            </div>
          </template>
          <p v-else-if="!isLoaded" class="text-gray-500">Loading demo credentials...</p>
          <p v-else class="text-gray-600">Demo credentials unavailable right now. You can still sign in below.</p>
        </div>

        <div class="flex gap-2">
          <button
            type="button"
            class="flex-1 min-h-11 py-2.5 px-4 bg-emerald-700 text-white rounded-xl hover:bg-emerald-800 active:scale-[0.98] disabled:opacity-50 disabled:cursor-not-allowed text-sm font-semibold transition-all duration-200 flex items-center justify-center gap-2 cursor-pointer focus-visible:outline-2 focus-visible:outline-emerald-700 focus-visible:outline-offset-2"
            :disabled="isLoading"
            @click="handleDemoLogin"
          >
            <Icon
              v-if="isLoading"
              icon="lucide:loader-2"
              class="w-4 h-4 animate-spin"
              aria-hidden="true"
            />
            <Icon v-else icon="lucide:log-in" class="w-4 h-4" aria-hidden="true" />
            {{ isLoading ? "Signing in..." : "Continue with Demo Account" }}
          </button>
          <button
            v-if="demoAccount"
            type="button"
            class="min-h-11 px-3.5 py-2.5 bg-white text-gray-700 border border-gray-300 rounded-xl hover:bg-gray-50 text-xs font-medium transition-colors cursor-pointer focus-visible:outline-2 focus-visible:outline-emerald-700 focus-visible:outline-offset-2"
            :disabled="isLoading"
            @click="fillDemoCredentials"
          >
            Fill Form
          </button>
        </div>
      </section>

      <!-- Credentials Card -->
      <section class="bg-white rounded-2xl border border-gray-200/80 shadow-sm overflow-hidden">
        <div class="flex border-b border-gray-100" role="tablist" aria-label="Authentication mode">
          <button
            type="button"
            role="tab"
            :aria-selected="mode === 'login'"
            class="flex-1 min-h-11 py-3 text-sm font-medium border-b-2 -mb-px transition-colors cursor-pointer focus-visible:outline-2 focus-visible:outline-emerald-700 focus-visible:outline-offset-[-2px]"
            :class="
              mode === 'login'
                ? 'border-emerald-700 text-emerald-700 bg-emerald-50/30'
                : 'border-transparent text-gray-600 hover:text-gray-900'
            "
            @click="switchMode('login')"
          >
            Sign In
          </button>
          <button
            type="button"
            role="tab"
            :aria-selected="mode === 'register'"
            class="flex-1 min-h-11 py-3 text-sm font-medium border-b-2 -mb-px transition-colors cursor-pointer focus-visible:outline-2 focus-visible:outline-emerald-700 focus-visible:outline-offset-[-2px]"
            :class="
              mode === 'register'
                ? 'border-emerald-700 text-emerald-700 bg-emerald-50/30'
                : 'border-transparent text-gray-600 hover:text-gray-900'
            "
            @click="switchMode('register')"
          >
            Create Account
          </button>
        </div>

        <form class="p-6 space-y-4" @submit.prevent="handleSubmit">
          <div
            v-if="localError || error"
            role="alert"
            class="p-3.5 bg-red-50 text-red-700 rounded-xl border border-red-200 text-sm flex items-center gap-2"
          >
            <Icon icon="lucide:alert-circle" class="w-4 h-4 shrink-0" aria-hidden="true" />
            <span>{{ localError || error }}</span>
          </div>

          <div v-if="mode === 'register'">
            <label for="auth-name" class="block text-xs font-medium text-gray-700 mb-1.5">
              Full Name
            </label>
            <input
              id="auth-name"
              v-model="name"
              type="text"
              maxlength="120"
              autocomplete="name"
              placeholder="Your full name"
              class="w-full min-h-11 px-3.5 py-2.5 text-base md:text-sm border border-gray-300 rounded-xl focus:border-emerald-700 focus-visible:outline-2 focus-visible:outline-emerald-700 focus-visible:outline-offset-2 transition-colors duration-200"
            />
          </div>

          <div>
            <label for="auth-email" class="block text-xs font-medium text-gray-700 mb-1.5">
              Email Address
            </label>
            <input
              id="auth-email"
              v-model="email"
              type="email"
              inputmode="email"
              maxlength="320"
              autocomplete="email"
              placeholder="you@example.edu"
              class="w-full min-h-11 px-3.5 py-2.5 text-base md:text-sm border border-gray-300 rounded-xl focus:border-emerald-700 focus-visible:outline-2 focus-visible:outline-emerald-700 focus-visible:outline-offset-2 transition-colors duration-200"
            />
          </div>

          <div>
            <label for="auth-password" class="block text-xs font-medium text-gray-700 mb-1.5">
              Password
            </label>
            <input
              id="auth-password"
              v-model="password"
              type="password"
              maxlength="128"
              :autocomplete="mode === 'login' ? 'current-password' : 'new-password'"
              placeholder="Minimum 8 characters"
              class="w-full min-h-11 px-3.5 py-2.5 text-base md:text-sm border border-gray-300 rounded-xl focus:border-emerald-700 focus-visible:outline-2 focus-visible:outline-emerald-700 focus-visible:outline-offset-2 transition-colors duration-200"
            />
          </div>

          <button
            type="submit"
            class="w-full min-h-11 py-2.5 px-4 bg-emerald-700 text-white rounded-xl hover:bg-emerald-800 active:scale-[0.98] disabled:opacity-50 disabled:cursor-not-allowed text-sm font-semibold transition-all duration-200 flex items-center justify-center gap-2 cursor-pointer focus-visible:outline-2 focus-visible:outline-emerald-700 focus-visible:outline-offset-2"
            :disabled="isLoading"
          >
            <Icon
              v-if="isLoading"
              icon="lucide:loader-2"
              class="w-4 h-4 animate-spin"
              aria-hidden="true"
            />
            {{
              isLoading
                ? "Processing..."
                : mode === "login"
                  ? "Sign In"
                  : "Create Account"
            }}
          </button>
        </form>
      </section>

      <!-- Public Verifier Shortcut -->
      <footer class="text-center space-y-2">
        <NuxtLink
          to="/verifier"
          class="inline-flex items-center justify-center gap-1.5 min-h-11 px-3 text-sm font-medium text-emerald-700 hover:text-emerald-800 transition-colors focus-visible:outline-2 focus-visible:outline-emerald-700 focus-visible:outline-offset-2 rounded-lg"
        >
          <Icon icon="lucide:shield-check" class="w-4 h-4" aria-hidden="true" />
          Verify a QR code without signing in
        </NuxtLink>
        <p class="text-xs text-gray-500">&copy; 2026 FAST RG. All Rights Reserved</p>
      </footer>
    </div>
  </main>
</template>
