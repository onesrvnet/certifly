import { z } from 'zod'
import { completeSetupStep } from '@certifly/core/auth/setup-wizard'

/**
 * Finish or skip a step of the first setup
 *
 * For the first admin only, while setup is unfinished (`setup_finished` otherwise). Answers the
 * next step, null after the last one; `sessions.get` has the current one as `setup`. The
 * passkey may be skipped. Email may be skipped only by someone with another way to sign in
 * (`setup_email_missing`).
 */
export default defineRpc(z.object({ step: z.enum(['passkey', 'master_key', 'email']), skip: z.boolean().optional() }), async (event, body) => {
  const { actor } = await requireAuth(event)
  return { data: { setup: await completeSetupStep(useContext(), actor, body) } }
})
