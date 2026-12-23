import { z } from 'zod'
import { listSshHostGroups } from '@certifly/core/ssh-host-groups'
import { presentSshHostGroup } from '@certifly/core/ssh-presenters'

/**
 * List SSH host groups
 *
 * Host groups alphabetically, each with its rules and counts. Operators and admins may list.
 */
export default defineRpc(z.object(paginationSchema), async (event, body) => {
  const { actor } = await requireAuth(event)
  const { rows, next_cursor } = await listSshHostGroups(useContext(), actor, body)
  return { data: rows.map((row) => presentSshHostGroup(actor, row)), next_cursor }
})
