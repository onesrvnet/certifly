import { z } from 'zod'
import { restoreSshSecurityKey } from '@certifly/core/ssh-security-keys'
import { presentSshSecurityKey } from '@certifly/core/ssh-presenters'

/**
 * Restore a security key
 *
 * Undoes a revocation; what the revocation ended stays ended. People restore keys they revoked
 * themselves, admins any key. Needs a recently re-authenticated browser session (`reauth_required`).
 */
export default defineRpc(z.object({ id: z.uuid() }), async (event, body) => {
  const { actor } = await requireAuth(event)
  return { data: presentSshSecurityKey(actor, await restoreSshSecurityKey(useContext(), actor, body.id)) }
})
