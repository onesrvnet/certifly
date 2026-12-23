import { z } from 'zod'
import { revokeSshUserKey } from '@certifly/core/ssh-user-keys'
import { presentSshUserKey } from '@certifly/core/ssh-presenters'

/**
 * Revoke an SSH key
 *
 * Gateways refuse it and end its sessions within seconds. One's own, admins anyone's. Needs a recently
 * re-authenticated browser session.
 */
export default defineRpc(z.object({ id: z.uuid() }), async (event, body) => {
  const { actor } = await requireAuth(event)
  return { data: presentSshUserKey(actor, await revokeSshUserKey(useContext(), actor, body.id)) }
})
