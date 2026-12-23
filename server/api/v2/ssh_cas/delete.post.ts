import { z } from 'zod'
import { deleteSshCa } from '@certifly/core/ssh-cas'

/**
 * Delete an SSH CA key
 *
 * Only one that does not sign (`ssh_ca_in_use`). A deleted key cannot be brought back. Admins
 * only, from a recently re-authenticated session; API keys are refused.
 */
export default defineRpc(z.object({ id: z.uuid() }), async (event, body) => {
  const { actor } = await requireAuth(event)
  await deleteSshCa(useContext(), actor, body.id)
  return { data: { deleted: true } }
})
