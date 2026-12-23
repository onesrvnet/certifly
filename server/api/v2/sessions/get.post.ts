import { z } from 'zod'
import { setupState } from '@certifly/core/auth/setup-wizard'
import { presentInstance, presentSession, presentUser } from '@certifly/core/presenters'

/**
 * Get the current session
 *
 * The signed-in person, what they may do on the instance, and (for a cookie session) the
 * session itself, including whether it was re-authenticated recently. `setup` is
 * what the first admin still has to do to finish setup, null for everyone else. A 401 means
 * signed out.
 */
export default defineRpc(z.object({}), async (event) => {
  const { user, session, actor } = await requireAuth(event)
  return {
    data: {
      user: presentUser(actor, user),
      instance: presentInstance(actor),
      session: session ? presentSession(session, session.id) : null,
      setup: await setupState(useContext(), actor),
    },
  }
})
