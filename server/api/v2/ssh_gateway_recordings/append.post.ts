import { z } from 'zod'
import { appendSshRecording, MAX_RECORDING_CHUNK_BYTES } from '@certifly/core/ssh-recordings'

/**
 * Add to a recording
 *
 * Called by a gateway with the next part of the recording: whole lines of an asciicast, in base64.
 * Parts are numbered from 0 and must arrive in order. Sending the last one again is accepted, so a
 * gateway can retry after a lost answer. `last` closes the recording.
 */
export default defineRpc(
  z.object({
    recording_id: z.uuid(),
    index: z.number().int().min(0),
    data: z.base64().max(Math.ceil(MAX_RECORDING_CHUNK_BYTES / 3) * 4),
    last: z.boolean().optional(),
  }),
  async (event, body) => {
    const gateway = await requireGateway(event)
    await appendSshRecording(useContext(), gateway, { ...body, data: Buffer.from(body.data, 'base64') })
    return { success: true }
  },
)
