import { z } from 'zod'
import { deleteSshRecording } from '@certifly/core/ssh-recordings'

/**
 * Delete an SSH recording
 *
 * Cannot be undone. Only for admins in the browser. Needs a recently re-authenticated session
 * (`reauth_required`).
 */
export default defineRpc(z.object({ id: z.uuid() }), async (event, body) => {
  const { actor } = await requireAuth(event)
  await deleteSshRecording(useContext(), actor, body.id)
  return { success: true }
})
