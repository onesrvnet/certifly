import { z } from 'zod'
import { listSshCas } from '@certifly/core/ssh-cas'
import { presentSshCa } from '@certifly/core/ssh-presenters'

/**
 * List the SSH CA keys
 *
 * At most two. The first one has the role `current` and signs; the other is `next` (added to
 * take over) or `previous` (signed before). Hosts should trust all of them; they can fetch them
 * from `/api/pki/ssh/ca.pub`. Every signed-in role may list.
 */
export default defineRpc(z.object({}), async (event) => {
  const { actor } = await requireAuth(event)
  return { data: (await listSshCas(useContext(), actor)).map((row) => presentSshCa(actor, row)) }
})
