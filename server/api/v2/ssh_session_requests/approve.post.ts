import { z } from 'zod'
import { approveSshSession } from '@certifly/core/ssh-sessions'
import { presentSshSessionRequest } from '@certifly/core/ssh-presenters'

/**
 * Approve an SSH session
 *
 * The second factor next to the SSH key: the person's own browser session, recently re-authenticated
 * (`reauth_required`).
 */
export default defineRpc(z.object({ id: z.uuid() }), async (event, body) => {
  const { actor } = await requireSession(event)
  return { data: presentSshSessionRequest(await approveSshSession(useContext(), actor, body.id)) }
})
