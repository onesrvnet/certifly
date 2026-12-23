import { z } from 'zod'
import { getChecklist } from '@certifly/core/setup-checklist'

/**
 * Get the "Get started" checklist
 *
 * Admins. What is left to set up on a new instance, each item `open`, `done` or `skipped`. An item
 * is done once the thing exists. `visible` is false after an admin hid the list, and on instances
 * set up before it existed; `items` is empty then.
 */
export default defineRpc(z.object({}), async (event) => {
  const { actor } = await requireAuth(event)
  return { data: await getChecklist(useContext(), actor) }
})
