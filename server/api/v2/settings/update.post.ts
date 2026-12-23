import { z } from 'zod'
import { RECORDING_RETENTION_SETTING } from '@certifly/core/ssh-recordings'
import { listSettings, setSetting } from '@certifly/core/settings'

/**
 * Update an instance setting
 *
 * Admins set one known key at a time. Only the key is written to the audit log. Needs a
 * recently re-authenticated session (`reauth_required`).
 */
export default defineRpc(
  z.discriminatedUnion('key', [
    z.object({ key: z.literal('instance.name'), value: z.string().trim().min(1).max(100) }),
    /** Days until recordings of SSH sessions are deleted. */
    z.object({ key: z.literal(RECORDING_RETENTION_SETTING), value: z.number().int().min(1).max(3650) }),
  ]),
  async (event, body) => {
    const { actor } = await requireAuth(event)
    const ctx = useContext()
    await setSetting(ctx, actor, body.key, body.value)
    return { data: await listSettings(ctx, actor) }
  },
)
