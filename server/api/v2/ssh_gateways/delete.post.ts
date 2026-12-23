import { z } from 'zod'
import { deleteSshGateway } from '@certifly/core/ssh-gateways'

/**
 * Remove an SSH gateway
 *
 * Its key stops working at once and its sessions end. Host groups that used it have no gateway until
 * another one is chosen. Admins with a recently re-authenticated browser session.
 */
export default defineRpc(z.object({ id: z.uuid() }), async (event, body) => {
  const { actor } = await requireAuth(event)
  await deleteSshGateway(useContext(), actor, body.id)
  return { success: true }
})
