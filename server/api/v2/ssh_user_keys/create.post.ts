import { z } from 'zod'
import { createSshUserKey } from '@certifly/core/ssh-user-keys'
import { presentSshUserKey } from '@certifly/core/ssh-presenters'

/**
 * Add an SSH key
 *
 * An ordinary key to sign in to gateways with; security keys are registered with the CLI
 * (`ssh_key_type`). A key belongs to one person (`ssh_key_already_registered`); a
 * revoked one is restored, not added again. Only for oneself, in a recently re-authenticated browser session.
 */
export default defineRpc(z.object({ name: z.string().max(200), public_key: sshPublicKeyLine }), async (event, body) => {
  const { actor } = await requireAuth(event)
  return { data: presentSshUserKey(actor, await createSshUserKey(useContext(), actor, body)) }
})
