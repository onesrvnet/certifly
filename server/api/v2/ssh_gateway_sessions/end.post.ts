import { z } from 'zod'
import { endGatewaySession, GATEWAY_END_REASONS } from '@certifly/core/ssh-sessions'

/**
 * Report the end of an SSH session
 *
 * Called by a gateway when a session closed or could not be opened.
 */
export default defineRpc(z.object({ session_id: z.uuid(), reason: z.enum(GATEWAY_END_REASONS) }), async (event, body) => {
  const gateway = await requireGateway(event)
  await endGatewaySession(useContext(), gateway, body)
  return { success: true }
})
