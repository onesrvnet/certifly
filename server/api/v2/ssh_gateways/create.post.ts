import { z } from 'zod'
import { createSshGateway } from '@certifly/core/ssh-gateways'
import { presentSshGateway } from '@certifly/core/ssh-presenters'

/**
 * Add an SSH gateway
 *
 * People connect to it at `public_host` and `public_port` (2222 when left out). It reaches hosts from
 * `source_addresses`; certificates for its sessions work from nowhere else. The answer carries the
 * `setup_token` once: the gateway registers with it within 24 hours. Admins with a recently
 * re-authenticated browser session.
 */
export default defineRpc(z.object({ name: z.string().max(200), public_host: z.string().max(253), public_port: z.number().int().optional(), source_addresses: z.array(z.string().max(64)).max(50) }), async (event, body) => {
  const { actor } = await requireAuth(event)
  const { row, token } = await createSshGateway(useContext(), actor, body)
  return { data: presentSshGateway(actor, row, token) }
})
