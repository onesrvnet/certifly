import { signOnDraft } from '@certifly/core/sign-on'
import { AppError } from '@certifly/core/errors'

/**
 * Sign in with a provider an admin has just entered, to prove that it works. Runs in the admin's
 * session, which stays as it is; the callback stores the settings when the sign-in succeeded.
 */
export default defineEventHandler(async (event) => {
  const auth = await getAuth(event)
  if (!auth?.session) return sendRedirect(event, `/login?redirect=${encodeURIComponent(SIGN_ON_PAGE)}`)
  await limit(event, 'signinRequest', `sign-on-test:${auth.user.id}`)
  const id = String(getQuery(event).id ?? '')
  try {
    const config = await signOnDraft(useContext(), auth.actor, id)
    return await startOidcFlow(event, config, { test: { id, session_id: auth.session.id } })
  } catch (error) {
    if (error instanceof AppError) return sendRedirect(event, withQuery(SIGN_ON_PAGE, 'test_error', error.code))
    throw error
  }
})
