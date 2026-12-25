import { z } from 'zod'
import { acceptSshHostKey } from '@certifly/core/ssh-sessions'
import { presentSshSessionTarget } from '@certifly/core/ssh-presenters'

/**
 * Save a new host key that a person accepted
 *
 * Called by a gateway when a host showed an unknown key and the person of the session accepted it.
 * The person must be an operator or admin. The key replaces all saved keys of the host. Answers
 * like `ssh_gateway_sessions.sign`, with a new certificate for `public_key`.
 */
export default defineRpc(z.object({ session_id: z.uuid(), host_public_key: sshPublicKeyLine, public_key: sshPublicKeyLine }), async (event, body) => {
  const gateway = await requireGateway(event)
  return { data: presentSshSessionTarget(await acceptSshHostKey(useContext(), gateway, body)) }
})
