import { z } from 'zod'
import { SSH_SESSION_SYNC_SECONDS, syncSshGateway } from '@certifly/core/ssh-sessions'

/**
 * Report a gateway's open SSH sessions
 *
 * Called by a gateway every `interval_seconds` with the sessions it holds open. `end` lists those it
 * must close now, because someone ended them or the person lost the access.
 */
export default defineRpc(z.object({ session_ids: z.array(z.uuid()).max(5000), version: z.string().max(100).optional() }), async (event, body) => {
  const gateway = await requireGateway(event)
  return { ...(await syncSshGateway(useContext(), gateway, body)), interval_seconds: SSH_SESSION_SYNC_SECONDS }
})
