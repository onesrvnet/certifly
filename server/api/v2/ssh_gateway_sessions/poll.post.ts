import { z } from 'zod'
import { pollSshSession } from '@certifly/core/ssh-sessions'

/**
 * Poll an SSH session
 *
 * Called by a gateway while the person decides. Errors: `ssh_session_denied`, `ssh_session_expired`.
 */
export default defineRpc(z.object({ session_id: z.uuid() }), async (event, body) => {
  const gateway = await requireGateway(event)
  return { status: await pollSshSession(useContext(), gateway, body.session_id) }
})
