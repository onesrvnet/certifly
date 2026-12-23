import { z } from 'zod'
import { getSignOnSettings } from '@certifly/core/sign-on'

/**
 * Get how single sign-on is set up
 *
 * Admins. `source` is `env` (the OIDC variables are set and win), `stored` (set up here) or
 * `none`. The client secret is never returned. `draft` holds what you entered when its test
 * sign-in has not worked yet, `callback_url` is the redirect URI to register with the provider,
 * and `dependent_users` counts the people who could not sign in without the provider.
 */
export default defineRpc(z.object({}), async (event) => {
  const { actor } = await requireAuth(event)
  return { data: { ...(await getSignOnSettings(useContext(), actor)), callback_url: oidcCallbackUrl() } }
})
