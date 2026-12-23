import { z } from 'zod'
import { listSshGateways } from '@certifly/core/ssh-gateways'
import { presentSshGateway } from '@certifly/core/ssh-presenters'

/**
 * List SSH gateways
 *
 * By name. Operators and admins.
 */
export default defineRpc(z.object({ ...paginationSchema }), async (event, body) => {
  const { actor } = await requireAuth(event)
  const { rows, next_cursor } = await listSshGateways(useContext(), actor, body)
  return { data: rows.map((row) => presentSshGateway(actor, row)), next_cursor }
})
