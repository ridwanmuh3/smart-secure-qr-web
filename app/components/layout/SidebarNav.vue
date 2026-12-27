<script setup lang="ts">
  import { Icon } from '@iconify/vue'

  const route = useRoute()
  const { user, fetchMe, logout } = useAuth()

  onMounted(() => {
    fetchMe()
  })

  const navItems = [
    { path: '/issuer', label: 'Create Document QR', icon: 'lucide:file-signature' },
    { path: '/verifier', label: 'Verify Document QR', icon: 'lucide:shield-check' },
    { path: '/keys', label: 'Manage Keys', icon: 'lucide:key-round' },
  ]
</script>

<template>
  <!-- SIDEBAR DESKTOP -->
  <section
    class="fixed left-0 top-0 h-screen w-70 bg-linear-to-b from-emerald-900 to-emerald-800 text-white flex flex-col z-50 shadow-xl invisible md:visible">
    <div class="px-5 py-6 border-b border-emerald-700/50">
      <div class="flex items-center gap-3">
        <div class="w-9 h-9 bg-emerald-500/20 rounded-lg flex items-center justify-center">
          <Icon icon="lucide:qr-code" class="w-5 h-5 text-emerald-300" aria-hidden="true" />
        </div>
        <div>
          <h1 class="text-base font-bold leading-tight tracking-tight">Smart Secure QR System</h1>
        </div>
      </div>
    </div>

    <nav class="flex-1 py-4 px-3 space-y-1" aria-label="Main navigation">
      <NuxtLink v-for="item in navItems" :key="item.path" :to="item.path"
        class="flex items-center gap-3 px-3 py-2.5 rounded-lg text-sm transition-all duration-200"
        :class="route.path === item.path
          ? 'bg-white/20 text-white font-medium shadow-sm'
          : 'text-emerald-100 hover:bg-white/8 hover:text-white'">
        <Icon :icon="item.icon" class="w-5 h-5 shrink-0" aria-hidden="true" />
        <span>{{ item.label }}</span>
      </NuxtLink>
    </nav>

    <!-- Session Account Section -->
    <div class="px-4 py-4 border-t border-emerald-700/50 space-y-3">
      <div v-if="user" class="space-y-2">
        <div class="flex items-center justify-between gap-2">
          <div class="min-w-0">
            <p class="text-xs font-semibold text-white truncate">{{ user.name }}</p>
            <p class="text-xs text-emerald-200 truncate">{{ user.email }}</p>
          </div>
          <span
            v-if="user.is_demo"
            class="px-2 py-0.5 text-[11px] rounded-full bg-amber-100 text-amber-800 font-medium shrink-0"
          >
            Demo
          </span>
        </div>
        <button
          type="button"
          class="w-full min-h-11 flex items-center justify-center gap-2 px-3 py-2.5 rounded-lg text-xs font-medium bg-white/10 text-white hover:bg-white/20 transition-colors cursor-pointer focus-visible:outline-2 focus-visible:outline-white focus-visible:outline-offset-2"
          @click="logout"
        >
          <Icon icon="lucide:log-out" class="w-4 h-4" aria-hidden="true" />
          Sign Out
        </button>
      </div>
      <NuxtLink
        v-else
        to="/login"
        class="w-full min-h-11 flex items-center justify-center gap-2 px-3 py-2.5 rounded-lg text-xs font-semibold bg-white text-emerald-900 hover:bg-emerald-50 transition-colors focus-visible:outline-2 focus-visible:outline-white focus-visible:outline-offset-2"
      >
        <Icon icon="lucide:log-in" class="w-4 h-4" aria-hidden="true" />
        Sign In / Demo Account
      </NuxtLink>
      <p class="text-xs text-emerald-200">&copy; 2026 FAST RG</p>
    </div>
  </section>
  <!-- NAVBAR MOBILE -->
  <section
    class="fixed left-0 bottom-0 right-0 h-16 w-full bg-linear-to-b from-emerald-900 to-emerald-800 text-white z-50 shadow-xl md:hidden flex items-center justify-center">
    <nav class="flex items-center justify-center w-full" aria-label="Mobile navigation">
      <NuxtLink v-for="item in navItems" :key="item.path" :to="item.path"
        class="flex-1 flex items-center flex-col justify-center gap-1 px-2 py-2 text-xs transition-all duration-200 min-h-11"
        :class="route.path === item.path
          ? 'bg-white/20 text-white font-medium shadow-sm border-l-2 border-white/40'
          : 'text-emerald-100 hover:bg-white/8 hover:text-white border-l-2 border-transparent'">
        <Icon :icon="item.icon" class="w-5 h-5 shrink-0" aria-hidden="true" />
        <span class="text-xs text-center truncate max-w-full">{{ item.label }}</span>
      </NuxtLink>
      <button
        v-if="user"
        type="button"
        aria-label="Sign Out"
        class="flex items-center flex-col justify-center gap-1 px-3 py-2 text-xs text-emerald-100 hover:bg-white/8 hover:text-white min-h-11 cursor-pointer"
        @click="logout"
      >
        <Icon icon="lucide:log-out" class="w-5 h-5 shrink-0" aria-hidden="true" />
        <span>Sign Out</span>
      </button>
      <NuxtLink
        v-else
        to="/login"
        class="flex items-center flex-col justify-center gap-1 px-3 py-2 text-xs text-emerald-100 hover:bg-white/8 hover:text-white min-h-11"
      >
        <Icon icon="lucide:log-in" class="w-5 h-5 shrink-0" aria-hidden="true" />
        <span>Sign In</span>
      </NuxtLink>
    </nav>
  </section>
</template>
