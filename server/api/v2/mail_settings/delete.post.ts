import { z } from 'zod'
import { deleteMailSettings, getMailSettings } from '@certifly/core/mail-settings'

/**
 * Remove the mail server
 *
 * People without a passkey or company sign-in cannot sign in afterwards. Refused for an admin who
 * is one of them (`mail_needed_to_sign_in`). Admins only, from a recently re-authenticated session.
 */
export default defineRpc(z.object({}), async (event) => {
  const { actor } = await requireAuth(event)
  const ctx = useContext()
  await deleteMailSettings(ctx, actor)
  return { data: await getMailSettings(ctx, actor) }
})
