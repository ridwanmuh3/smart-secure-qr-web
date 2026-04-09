export default defineNuxtRouteMiddleware((to) => {
  if (!import.meta.client) return

  const code = to.query.code
  if (typeof code !== 'string' || !code) return

  const config = useRuntimeConfig()
  const targetBase = String(
    config.public.oauthRedirectBase || 'https://smart-secure-qrcode.netlify.app',
  ).replace(/\/+$/, '')

  const current = window.location.origin.replace(/\/+$/, '')
  if (current === targetBase) return

  const target = new URL(`${targetBase}/oauth/google`)
  target.searchParams.set('code', code)

  const redirect = to.query.redirect
  if (typeof redirect === 'string' && redirect.startsWith('/')) {
    target.searchParams.set('redirect', redirect)
  }

  window.location.replace(target.toString())
})
