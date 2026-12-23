import { getSignOnSettings, updateSignOn } from '@certifly/core/sign-on'

/**
 * Set up single sign-on
 *
 * Looks the provider up first (`sign_on_unreachable` when that fails). A new or changed provider is
 * stored only after you signed in with it: open `test_url` in the same browser within ten minutes.
 * `test_url` is null when only the name or who may join changed; that is stored at once. Without
 * `client_secret`, the one entered before is kept as long as issuer and client are the same
 * (`sign_on_secret_required` otherwise). Refused while the OIDC variables are set
 * (`sign_on_set_in_env`). Admins only, from a recently re-authenticated session.
 */
export default defineRpc(signOnInput, async (event, body) => {
  const { actor } = await requireAuth(event)
  const ctx = useContext()
  const draft = await updateSignOn(ctx, actor, body, reachProvider)
  return {
    data: { ...(await getSignOnSettings(ctx, actor)), callback_url: oidcCallbackUrl() },
    test_url: draft && `/auth/oidc/test?id=${draft}`,
  }
})
