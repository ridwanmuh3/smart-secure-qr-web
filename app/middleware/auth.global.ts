export default defineNuxtRouteMiddleware(async (to) => {
  // Let OAuth callback handling/host-guard run first when auth code is present.
  if (typeof to.query.code === 'string' && to.query.code) return
  if (to.path === '/login' || to.path === '/oauth/google') return

  const user = useSupabaseUser()
  if (user.value) return

  const supabase = useSupabaseClient()
  const { data } = await supabase.auth.getUser()
  if (data.user) {
    user.value = data.user
    return
  }

  const redirect = encodeURIComponent(to.fullPath || '/')
  return navigateTo(`/login?redirect=${redirect}`)
})
