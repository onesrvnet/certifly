import { z } from 'zod'
import { identifySshKey } from '@certifly/core/ssh-sessions'
import { presentSshKeyOwner } from '@certifly/core/ssh-presenters'

/**
 * Look up whose SSH key it is
 *
 * Called by a gateway after the client has proven it holds the key. `data` is null for a key that is
 * not registered, is revoked or belongs to a deactivated person.
 */
export default defineRpc(z.object({ public_key: sshPublicKeyLine }), async (event, body) => {
  await requireGateway(event)
  return { data: presentSshKeyOwner(await identifySshKey(useContext(), body.public_key)) }
})
