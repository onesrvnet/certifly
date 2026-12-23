import { z } from 'zod'
import { getSshSession } from '@certifly/core/ssh-sessions'
import { presentSshSession } from '@certifly/core/ssh-presenters'

/**
 * Get an SSH session
 *
 * One's own; admins get anyone's.
 */
export default defineRpc(z.object({ id: z.uuid() }), async (event, body) => {
  const { actor } = await requireAuth(event)
  return { data: presentSshSession(actor, await getSshSession(useContext(), actor, body.id)) }
})
