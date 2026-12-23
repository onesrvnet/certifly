import { z } from 'zod'
import { signInSshGateway } from '@certifly/core/ssh-gateways'

/**
 * Sign a gateway in
 *
 * Called by the gateway. `signature` is an armored SSHSIG with namespace `certifly-gateway@certifly`
 * over the text `certifly gateway sign-in`, the audience, the gateway id and `timestamp`
 * (milliseconds), one per line and no newline at the end. Answers with an access token for an hour,
 * which replaces the previous one. Errors: `gateway_clock_skew`, `gateway_not_verified`.
 */
export default defineRpc(z.object({ gateway_id: z.uuid(), timestamp: z.number().int(), signature: z.string().max(16_384) }), async (event, body) => {
  await limit(event, 'sshGatewaySignIn', clientIp(event))
  const { access_token, expires_at } = await signInSshGateway(useContext(), body)
  return { access_token, expires_at: expires_at.toISOString() }
})
