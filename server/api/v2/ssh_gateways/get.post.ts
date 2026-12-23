import { z } from 'zod'
import { getSshGateway } from '@certifly/core/ssh-gateways'
import { presentSshGateway } from '@certifly/core/ssh-presenters'

/**
 * Get an SSH gateway
 *
 * Operators and admins.
 */
export default defineRpc(z.object({ id: z.uuid() }), async (event, body) => {
  const { actor } = await requireAuth(event)
  return { data: presentSshGateway(actor, await getSshGateway(useContext(), actor, body.id)) }
})
