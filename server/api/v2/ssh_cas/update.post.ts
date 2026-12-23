import { z } from 'zod'
import { activateSshCa } from '@certifly/core/ssh-cas'
import { presentSshCa } from '@certifly/core/ssh-presenters'

/**
 * Make an SSH CA key the current one
 *
 * From now on gateways log in with certificates this key signed. Hosts that do not trust it yet
 * refuse them. The key it replaces stays, so switching back works the same way. Admins only,
 * from a recently re-authenticated session; API keys are refused.
 */
export default defineRpc(z.object({ id: z.uuid(), role: z.literal('current') }), async (event, { id }) => {
  const { actor } = await requireAuth(event)
  return { data: presentSshCa(actor, await activateSshCa(useContext(), actor, id)) }
})
