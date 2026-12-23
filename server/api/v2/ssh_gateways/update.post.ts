import { z } from 'zod'
import { updateSshGateway } from '@certifly/core/ssh-gateways'
import { presentSshGateway } from '@certifly/core/ssh-presenters'

/**
 * Update an SSH gateway
 *
 * Changes what is given. Admins with a recently re-authenticated browser session.
 */
export default defineRpc(z.object({ id: z.uuid(), name: z.string().max(200).optional(), public_host: z.string().max(253).optional(), public_port: z.number().int().optional(), source_addresses: z.array(z.string().max(64)).max(50).optional() }), async (event, body) => {
  const { actor } = await requireAuth(event)
  const { id, ...input } = body
  return { data: presentSshGateway(actor, await updateSshGateway(useContext(), actor, id, input)) }
})
