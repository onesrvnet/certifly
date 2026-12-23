import { z } from 'zod'
import { listSshSessions } from '@certifly/core/ssh-sessions'
import { presentSshSession } from '@certifly/core/ssh-presenters'

/**
 * List SSH sessions
 *
 * Newest first. People see their own, admins everyone's. Filter by `user_id`, `host_id` or `status`.
 */
export default defineRpc(z.object({ user_id: z.uuid().optional(), host_id: z.uuid().optional(), status: z.enum(['pending', 'approved', 'denied', 'active', 'ended']).optional(), ...paginationSchema }), async (event, body) => {
  const { actor } = await requireAuth(event)
  const { rows, next_cursor } = await listSshSessions(useContext(), actor, body)
  return { data: rows.map((row) => presentSshSession(actor, row)), next_cursor }
})
