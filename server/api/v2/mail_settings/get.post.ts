import { z } from 'zod'
import { getMailSettings } from '@certifly/core/mail-settings'

/**
 * Get how this instance sends mail
 *
 * Admins. `source` is `env` (SMTP_URL is set and wins), `stored` (set up here), `log` (development:
 * mails go to the server's log) or `none`. The password is never returned, only `has_password`.
 * `email_only_users` counts the people who could not sign in without mail.
 */
export default defineRpc(z.object({}), async (event) => {
  const { actor } = await requireAuth(event)
  return { data: await getMailSettings(useContext(), actor) }
})
