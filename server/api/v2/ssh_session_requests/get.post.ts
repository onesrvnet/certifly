import { z } from 'zod'
import { getSshSessionRequest } from '@certifly/core/ssh-sessions'
import { presentSshSessionRequest } from '@certifly/core/ssh-presenters'

/**
 * Get an SSH session that waits for approval
 *
 * For the approval page: the host, the login, where the connection comes from and the code. Only the
 * person's own; others, unknown and expired ones are `ssh_session_expired`. Needs a browser session.
 */
export default defineRpc(z.object({ id: z.uuid() }), async (event, body) => {
  const { actor } = await requireSession(event)
  return { data: presentSshSessionRequest(await getSshSessionRequest(useContext(), actor, body.id)) }
})
