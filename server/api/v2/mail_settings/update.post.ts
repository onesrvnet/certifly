import { getMailSettings, updateMailSettings } from '@certifly/core/mail-settings'

/**
 * Set up the mail server
 *
 * Connects and signs in to the server first and stores nothing when that fails; `details.answer`
 * then holds what the server said. Without `password`, the stored one is kept as long as server
 * and user are the same (`mail_password_required` otherwise). Refused while SMTP_URL is set
 * (`mail_set_in_env`). Admins only, from a recently re-authenticated session.
 */
export default defineRpc(smtpInput, async (event, body) => {
  const { actor } = await requireAuth(event)
  const ctx = useContext()
  await updateMailSettings(ctx, actor, body)
  return { data: await getMailSettings(ctx, actor) }
})
