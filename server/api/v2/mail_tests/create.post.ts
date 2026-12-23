import { z } from 'zod'
import { sendMailTest } from '@certifly/core/mail-settings'

/**
 * Send a test mail
 *
 * Sends a mail to your own address, through the mail server in `smtp` (not saved) or else the
 * current one. When it fails, `details.answer` holds what the server said. Admins only, from a
 * recently re-authenticated session.
 */
export default defineRpc(z.object({ smtp: smtpInput.optional() }), async (event, body) => {
  const { actor } = await requireAuth(event)
  return { data: await sendMailTest(useContext(), actor, body.smtp) }
})
