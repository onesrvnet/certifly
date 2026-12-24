import { z } from 'zod'
import { createJoinToken } from '@certifly/core/ssh-hosts'

/**
 * Create a host join token
 *
 * A `cfj_` token with which one host can join `host_group_id` within 24 hours. The `token` is in this
 * answer only; certifly keeps a hash. Admins only, from a recently re-authenticated session
 * (`reauth_required`); API keys are refused.
 */
export default defineRpc(z.object({ host_group_id: z.uuid() }), async (event, body) => {
  const { actor } = await requireAuth(event)
  const { row, token } = await createJoinToken(useContext(), actor, body.host_group_id)
  return { data: { id: row.id, token, expires_at: row.expires_at.toISOString() } }
})
