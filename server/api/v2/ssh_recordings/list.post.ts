import { z } from 'zod'
import { listSshRecordings } from '@certifly/core/ssh-recordings'
import { presentSshRecording } from '@certifly/core/ssh-presenters'

/**
 * List the recordings of an SSH session
 *
 * One per shell or command, oldest first. Only for admins in the browser.
 */
export default defineRpc(z.object({ session_id: z.uuid() }), async (event, body) => {
  const { actor } = await requireAuth(event)
  return { data: (await listSshRecordings(useContext(), actor, body)).map((row) => presentSshRecording(actor, row)) }
})
