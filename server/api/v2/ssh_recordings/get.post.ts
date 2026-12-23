import { z } from 'zod'
import { readSshRecording } from '@certifly/core/ssh-recordings'

/**
 * Watch an SSH recording
 *
 * Answers with a part of the recording as asciicast lines and with `next`, where the following part
 * starts. Ask again from there until `complete` is true; while the session still runs, more arrives.
 * Watching from the start is written to the audit log. Only for admins in the browser.
 */
export default defineRpc(z.object({ id: z.uuid(), index: z.number().int().min(0).optional(), offset: z.number().int().min(0).optional() }), async (event, body) => {
  const { actor } = await requireAuth(event)
  return { data: await readSshRecording(useContext(), actor, body) }
})
