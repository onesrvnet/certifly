import { z } from 'zod'
import { listGatewayHosts } from '@certifly/core/ssh-sessions'
import { presentReachableHost } from '@certifly/core/ssh-presenters'

/**
 * List the hosts a key can reach through this gateway
 *
 * Called by a gateway to show a person their hosts, after they have proven they hold the key. Leaves out
 * hosts whose key policy or address rule would refuse them. Sorted by name, at most 2000.
 */
export default defineRpc(z.object({ public_key: sshPublicKeyLine, source_ip: z.string().max(64) }), async (event, body) => {
  const gateway = await requireGateway(event)
  return { data: (await listGatewayHosts(useContext(), gateway, body)).map(presentReachableHost) }
})
