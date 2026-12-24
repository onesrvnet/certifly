import { z } from 'zod'
import { listAcmeOrders } from '@certifly/core/acme'
import { presentAcmeOrder } from '@certifly/core/presenters'

/**
 * List ACME orders
 *
 * The orders clients placed through one template's ACME directory, newest first. An order whose
 * check failed has status `invalid`, and `failures` says for which name, with which challenge and
 * why. Orders are removed about 30 days after they expire. Every signed-in role that can read the
 * template may list.
 */
export default defineRpc(z.object({ template_id: z.uuid(), status: z.enum(['pending', 'ready', 'processing', 'valid', 'invalid']).optional(), ...paginationSchema }), async (event, body) => {
  const { actor } = await requireAuth(event)
  const { rows, next_cursor } = await listAcmeOrders(useContext(), actor, body)
  return { data: rows.map(presentAcmeOrder), next_cursor }
})
