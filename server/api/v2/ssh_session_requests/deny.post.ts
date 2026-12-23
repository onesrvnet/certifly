import { z } from 'zod'
import { denySshSession } from '@certifly/core/ssh-sessions'
import { presentSshSessionRequest } from '@certifly/core/ssh-presenters'

/**
 * Deny an SSH session
 *
 * Also stops earlier approvals from counting for new sessions. Only the person's own browser session.
 */
export default defineRpc(z.object({ id: z.uuid() }), async (event, body) => {
  const { actor } = await requireSession(event)
  return { data: presentSshSessionRequest(await denySshSession(useContext(), actor, body.id)) }
})
