import { z } from 'zod'
import { deleteSignOn, getSignOnSettings } from '@certifly/core/sign-on'

/**
 * Remove single sign-on
 *
 * People without a passkey cannot sign in afterwards when the instance sends no email. Refused for
 * an admin who is one of them (`sign_on_needed_to_sign_in`). Admins only, from a recently
 * re-authenticated session.
 */
export default defineRpc(z.object({}), async (event) => {
  const { actor } = await requireAuth(event)
  const ctx = useContext()
  await deleteSignOn(ctx, actor)
  return { data: { ...(await getSignOnSettings(ctx, actor)), callback_url: oidcCallbackUrl() } }
})
