import { z } from 'zod'
import { joinTokenHost } from '@certifly/core/ssh-hosts'

/** Get a host join token: the `host` that joined with it, or null while none has. Admins only, from an interactive session. */
export default defineRpc(z.object({ id: z.uuid() }), async (event, body) => {
  const { actor } = await requireAuth(event)
  return { data: { id: body.id, host: await joinTokenHost(useContext(), actor, body.id) } }
})
