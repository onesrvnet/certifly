import { z } from 'zod'
import { restoreSshUserKey } from '@certifly/core/ssh-user-keys'
import { presentSshUserKey } from '@certifly/core/ssh-presenters'

/**
 * Restore an SSH key
 *
 * Undoes a revocation; what the revocation ended stays ended. People restore keys they revoked
 * themselves, admins any key. Needs a recently re-authenticated browser session (`reauth_required`).
 */
export default defineRpc(z.object({ id: z.uuid() }), async (event, body) => {
  const { actor } = await requireAuth(event)
  return { data: presentSshUserKey(actor, await restoreSshUserKey(useContext(), actor, body.id)) }
})
