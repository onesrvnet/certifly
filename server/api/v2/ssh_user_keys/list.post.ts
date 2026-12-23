import { z } from 'zod'
import { listSshUserKeys } from '@certifly/core/ssh-user-keys'
import { presentSshUserKey } from '@certifly/core/ssh-presenters'

/**
 * List SSH keys
 *
 * One's own; admins list anyone's with `user_id`.
 */
export default defineRpc(z.object({ user_id: z.uuid().optional() }), async (event, body) => {
  const { actor } = await requireAuth(event)
  return { data: (await listSshUserKeys(useContext(), actor, body)).map((key) => presentSshUserKey(actor, key)) }
})
