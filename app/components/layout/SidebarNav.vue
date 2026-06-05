<script setup lang="ts">
  import { Icon } from '@iconify/vue'

  const route = useRoute()
  const supabase = useSupabaseClient()
  const user = useSupabaseUser()
  const isLoggingOut = ref(false)

  const navItems = [
    { path: '/issuer', label: 'Create Document QR', icon: 'lucide:file-signature' },
    { path: '/verifier', label: 'Verify Document QR', icon: 'lucide:shield-check' },
    { path: '/keys', label: 'Manage Keys', icon: 'lucide:key-round' },
  ]

  // Prefer full name, then email, for the authenticated user label.
  const userLabel = computed(() => {
    const meta = user.value?.user_metadata
    const displayName = typeof meta?.full_name === 'string' ? meta.full_name : ''
    const email = user.value?.email || ''
    return displayName || email || 'Authenticated User'
  })

  /** Sign out current user and return to login page. */
  async function logout() {
    isLoggingOut.value = true
    await supabase.auth.signOut()
    isLoggingOut.value = false
    await navigateTo('/login', { replace: true })
  }
</script>

<template>
  <!-- SIDEBAR DESKTOP -->
  <section
    class="fixed left-0 top-0 h-screen w-70 bg-linear-to-b from-emerald-900 to-emerald-800 text-white flex flex-col z-50 shadow-xl invisible md:visible">
    <div class="px-5 py-6 border-b border-emerald-700/50">
      <div class="flex items-center gap-3">
        <div class="w-9 h-9 bg-emerald-500/20 rounded-lg flex items-center justify-center">
          <Icon icon="lucide:qr-code" class="w-5 h-5 text-emerald-300" />
        </div>
        <div>
          <h1 class="text-base font-bold leading-tight tracking-tight">Smart Secure QR System</h1>
        </div>
      </div>
    </div>

    <nav class="flex-1 py-4 px-3 space-y-1">
      <NuxtLink v-for="item in navItems" :key="item.path" :to="item.path"
        class="flex items-center gap-3 px-3 py-2.5 rounded-lg text-sm transition-all duration-200" :class="route.path === item.path
          ? 'bg-white/15 text-white font-medium shadow-sm backdrop-blur-sm'
          : 'text-emerald-200 hover:bg-white/8 hover:text-white'">
        <Icon :icon="item.icon" class="w-5 h-5 shrink-0" />
        <span>{{ item.label }}</span>
      </NuxtLink>
    </nav>

    <div class="px-5 py-4 border-t border-emerald-700/50 text-xs text-emerald-300 space-y-3">
      <div class="rounded-lg bg-white/10 px-3 py-2 border border-white/10">
        <p class="text-[11px] text-emerald-200/90">Logged in as</p>
        <p class="text-xs text-white font-medium truncate" :title="userLabel">{{ userLabel }}</p>
      </div>
      <button
        class="w-full flex items-center justify-center gap-2 rounded-lg border border-emerald-600/60 bg-emerald-800/70 px-3 py-2 text-xs text-emerald-100 hover:bg-emerald-700/70 transition cursor-pointer disabled:opacity-60"
        :disabled="isLoggingOut"
        @click="logout"
      >
        <Icon v-if="isLoggingOut" icon="lucide:loader-2" class="w-3.5 h-3.5 animate-spin" />
        <Icon v-else icon="lucide:log-out" class="w-3.5 h-3.5" />
        {{ isLoggingOut ? 'Signing out...' : 'Logout' }}
      </button>
      <p>&copy; 2026 FAST RG. All Rights Reserved</p>
    </div>
  </section>
  <!-- NAVBAR MOBILE -->
  <section
    class="fixed left-0 bottom-0 right-0 h-16 w-full bg-linear-to-b from-emerald-900 to-emerald-800 text-white z-50 shadow-xl md:hidden flex items-center justify-center">
    <nav class="flex items-center justify-center w-full">
      <NuxtLink v-for="item in navItems" :key="item.path" :to="item.path"
        class="flex-1 flex items-center flex-col justify-center gap-1.5 px-2.5 py-2.5  text-sm transition-all duration-200"
        :class="route.path === item.path
          ? 'bg-white/15 text-white font-medium shadow-sm backdrop-blur-sm'
          : 'text-emerald-200 hover:bg-white/8 hover:text-white'">
        <Icon :icon="item.icon" class="w-5 h-5 shrink-0" />
        <span class="text-xs text-center">{{ item.label }}</span>
      </NuxtLink>
      <button
        class="flex-1 flex items-center flex-col justify-center gap-1.5 px-2.5 py-2.5 text-emerald-200 hover:bg-white/8 hover:text-white transition-all duration-200 cursor-pointer"
        :disabled="isLoggingOut"
        @click="logout"
      >
        <Icon v-if="isLoggingOut" icon="lucide:loader-2" class="w-5 h-5 animate-spin shrink-0" />
        <Icon v-else icon="lucide:log-out" class="w-5 h-5 shrink-0" />
        <span class="text-xs text-center">{{ isLoggingOut ? 'Wait' : 'Logout' }}</span>
      </button>
    </nav>
  </section>
</template>
