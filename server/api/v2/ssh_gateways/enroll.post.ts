import { z } from 'zod'
import { enrollSshGateway } from '@certifly/core/ssh-gateways'

/**
 * Register a gateway's key
 *
 * Called by the gateway, with its setup token as the credential (`invalid_token` when unknown, spent
 * or expired). `public_key` is the Ed25519 key it will sign in with, `host_public_key` the one it
 * shows to people. Repeating the call with the same key is allowed. `audience` goes into the
 * statement of `ssh_gateways.sign_in`.
 */
export default defineRpc(z.object({ token: z.string().max(200), public_key: sshPublicKeyLine, host_public_key: sshPublicKeyLine, version: z.string().max(100).optional() }), async (event, body) => {
  await limit(event, 'sshGatewaySignIn', clientIp(event))
  const { gateway, audience } = await enrollSshGateway(useContext(), { ...body, ip: requestIp(event) })
  return { gateway_id: gateway.id, audience, public_port: gateway.public_port }
})
