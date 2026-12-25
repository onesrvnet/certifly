import { z } from 'zod'
import { signSshSession } from '@certifly/core/ssh-sessions'
import { presentSshSessionTarget } from '@certifly/core/ssh-presenters'

/**
 * Get the certificate for an SSH session
 *
 * Called by a gateway once for an approved session, with a key it made for it. Access is checked
 * again (`ssh_no_access`). With `retry` it also works for a session that could not reach its host yet,
 * up to 15 minutes after the first call. Answers with a certificate for this login that lasts two minutes and only
 * works from the gateway's addresses, where to connect, and the host keys to accept there.
 */
export default defineRpc(z.object({ session_id: z.uuid(), public_key: sshPublicKeyLine, retry: z.boolean().optional() }), async (event, body) => {
  const gateway = await requireGateway(event)
  return { data: presentSshSessionTarget(await signSshSession(useContext(), gateway, body)) }
})
