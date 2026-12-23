import { z } from 'zod'
import { regenerateGatewaySetupToken } from '@certifly/core/ssh-gateways'
import { presentSshGateway } from '@certifly/core/ssh-presenters'

/**
 * Create a new setup token
 *
 * To install a gateway again. The answer carries the `setup_token` once; the key the gateway has now
 * works until the token is used. Admins with a recently re-authenticated browser session.
 */
export default defineRpc(z.object({ id: z.uuid() }), async (event, body) => {
  const { actor } = await requireAuth(event)
  const { row, token } = await regenerateGatewaySetupToken(useContext(), actor, body.id)
  return { data: presentSshGateway(actor, row, token) }
})
