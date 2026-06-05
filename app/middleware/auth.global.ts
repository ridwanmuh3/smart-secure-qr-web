/** Protect all app routes except login/OAuth by requiring Supabase session. */
export default defineNuxtRouteMiddleware(async (to) => {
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
