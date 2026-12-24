import { z } from 'zod'
import { updateGatewaySession } from '@certifly/core/ssh-sessions'

const algorithm = z.string().regex(/^[\x21-\x2b\x2d-\x7e]{1,64}$/)

/**
 * Report the key exchanges of an SSH session
 *
 * Called by a gateway once it is connected to the host, with the names of the key exchange methods
 * that the client and the gateway (`client_key_exchange`) and the gateway and the host
 * (`host_key_exchange`) agreed on.
 */
export default defineRpc(z.object({ session_id: z.uuid(), client_key_exchange: algorithm, host_key_exchange: algorithm }), async (event, body) => {
  const gateway = await requireGateway(event)
  await updateGatewaySession(useContext(), gateway, body)
  return { success: true }
})
