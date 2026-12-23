import { z } from 'zod'
import { endSshSession } from '@certifly/core/ssh-sessions'
import { presentSshSession } from '@certifly/core/ssh-presenters'

/**
 * End an SSH session
 *
 * The gateway closes the connection within seconds. One's own; admins end anyone's.
 */
export default defineRpc(z.object({ id: z.uuid() }), async (event, body) => {
  const { actor } = await requireAuth(event)
  return { data: presentSshSession(actor, await endSshSession(useContext(), actor, body.id)) }
})
