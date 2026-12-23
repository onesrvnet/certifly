import { z } from 'zod'
import { createSshRecording, SSH_RECORDING_KINDS } from '@certifly/core/ssh-recordings'

/**
 * Start a recording
 *
 * Called by a gateway for each shell or command of a recorded session, before anything is shown.
 * `kind` says what it is of; `sftp` and `port_forwarding` hold names and sizes, not contents.
 */
export default defineRpc(z.object({ session_id: z.uuid(), kind: z.enum(SSH_RECORDING_KINDS) }), async (event, body) => {
  const gateway = await requireGateway(event)
  const recording = await createSshRecording(useContext(), gateway, body)
  return { data: { recording_id: recording.id } }
})
