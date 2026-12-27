/** Protect issuer and key-management routes; public verifier routes stay open. */
export default defineNuxtRouteMiddleware(async (to) => {
  const { user, fetchMe } = useAuth();
  if (!user.value) {
    await fetchMe();
  }
  if (!user.value) {
    const redirect = to.fullPath && to.fullPath.startsWith("/") ? to.fullPath : "/issuer";
    return navigateTo({ path: "/login", query: { redirect } });
  }
});
