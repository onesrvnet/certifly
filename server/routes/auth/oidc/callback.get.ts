import type { H3Event } from 'h3'
import * as client from 'openid-client'
import { confirmIdentity, provisionUser } from '@certifly/core/auth/provision'
import { assertFreshAuthTime, reauthenticateSession } from '@certifly/core/auth/sessions'
import { AppError } from '@certifly/core/errors'
import { syncProviderGroups } from '@certifly/core/groups'
import { type ActiveSignOn, activeSignOn, finishSignOnTest, mayJoin, signOnDraft } from '@certifly/core/sign-on'

/** How old the provider's sign-in may be when its answer arrives, for a re-authentication. */
const REAUTH_MAX_AGE_SECONDS = 5 * 60

/**
 * Complete an OpenID Connect flow. For a sign-in: verify the response, find or create the
 * account (the provider must vouch for the email address), start a session and go to
 * the page they wanted;
 * a refusal returns to the sign-in page with an error code. For a re-authentication: check
 * that the provider signed in the same person just now, mark the session re-authenticated and
 * return to the page it started from (with `?reauth_error=` when that failed).
 * For a test of new settings: store them when the sign-in worked and return to the settings page.
 */
export default defineEventHandler(async (event) => {
  await limit(event, 'signinVerify', clientIp(event))
  const flow = await authFlowSession(event)
  const { codeVerifier, state, setupToken, reauth, return_to, test } = flow.data
  await flow.clear()

  if (test) return finishTest(event, { codeVerifier, state, test })
  const config = await activeSignOn(useContext())
  if (!config) throw createError({ statusCode: 404 })
  if (reauth) return finishReauth(event, config, { codeVerifier, state, reauth })

  const returnTo = safeReturnPath(return_to)
  const loginPath = returnTo === '/' ? '/login' : withQuery('/login', 'redirect', returnTo)
  const fail = (code: string) => sendRedirect(event, withQuery(loginPath, 'error', code))
  if (!codeVerifier || !state) return fail('oidc_state')

  try {
    const tokens = await client.authorizationCodeGrant(await oidcConfiguration(config), new URL(getRequestURL(event).search, oidcCallbackUrl()), {
      pkceCodeVerifier: codeVerifier,
      expectedState: state,
    })
    const profile = oidcProfile(tokens.claims(), config)
    const user = await provisionUser(useContext(), profile, { method: 'oidc', setup_token: setupToken, oidc_may_join: mayJoin(config, profile.email) })
    // A failing group sync must not lock anyone out; memberships stay as they were until the next sign-in.
    await syncProviderGroups(useContext(), user, profile.groups).catch((error) => logServerError('[auth] syncing provider groups failed', error, { provider: config.provider }))
    await signIn(event, user, 'oidc')
    return sendRedirect(event, returnTo)
  } catch (error) {
    if (error instanceof ProviderError || error instanceof AppError) return fail(error.code)
    logServerError('[auth] oidc sign-in failed', error, { provider: config.provider })
    return fail('oidc_failed')
  }
})

async function finishReauth(
  event: H3Event,
  config: ActiveSignOn,
  flow: { codeVerifier?: string; state?: string; reauth: { session_id: string; return_to: string; started_at: number } },
) {
  const returnTo = safeReturnPath(flow.reauth.return_to)
  const fail = (code: string) => sendRedirect(event, withQuery(returnTo, 'reauth_error', code))
  // The flow must finish in the session that started it.
  const auth = await getAuth(event)
  if (!auth?.session || auth.session.id !== flow.reauth.session_id) return sendRedirect(event, `/login?redirect=${encodeURIComponent(returnTo)}`)
  if (!flow.codeVerifier || !flow.state) return fail('oidc_state')

  try {
    const tokens = await client.authorizationCodeGrant(await oidcConfiguration(config), new URL(getRequestURL(event).search, oidcCallbackUrl()), {
      pkceCodeVerifier: flow.codeVerifier,
      expectedState: flow.state,
      // Makes the library insist on `auth_time`, which a provider must send when asked for `max_age`.
      maxAge: REAUTH_MAX_AGE_SECONDS,
    })
    const claims = tokens.claims()
    assertFreshAuthTime(claims?.auth_time, new Date(flow.reauth.started_at))
    const ctx = useContext()
    await confirmIdentity(ctx, auth.actor, oidcProfile(claims, config))
    await reauthenticateSession(ctx, auth.actor, auth.session.id, 'oidc')
    return sendRedirect(event, withQuery(returnTo, 'reauth', 'done'))
  } catch (error) {
    if (error instanceof ProviderError || error instanceof AppError) return fail(error.code)
    // The library's own check of `auth_time` against `maxAge`.
    if (error instanceof client.ClientError && error.code === 'OAUTH_JWT_TIMESTAMP_CHECK_FAILED') return fail('reauth_stale')
    logServerError('[auth] oidc re-authentication failed', error, { provider: config.provider })
    return fail('oidc_failed')
  }
}

async function finishTest(event: H3Event, flow: { codeVerifier?: string; state?: string; test: { id: string; session_id: string } }) {
  const fail = (code: string) => sendRedirect(event, withQuery(SIGN_ON_PAGE, 'test_error', code))
  // The test must finish in the session that started it.
  const auth = await getAuth(event)
  if (!auth?.session || auth.session.id !== flow.test.session_id) return sendRedirect(event, `/login?redirect=${encodeURIComponent(SIGN_ON_PAGE)}`)
  if (!flow.codeVerifier || !flow.state) return fail('oidc_state')

  try {
    const ctx = useContext()
    const config = await signOnDraft(ctx, auth.actor, flow.test.id)
    const tokens = await client.authorizationCodeGrant(await oidcConfiguration(config), new URL(getRequestURL(event).search, oidcCallbackUrl()), {
      pkceCodeVerifier: flow.codeVerifier,
      expectedState: flow.state,
    })
    // Refuses a provider that does not vouch for email addresses: nobody could sign in with it.
    oidcProfile(tokens.claims(), { ...config, provider: 'oidc' })
    await finishSignOnTest(ctx, auth.actor, flow.test.id)
    return sendRedirect(event, withQuery(SIGN_ON_PAGE, 'test', 'done'))
  } catch (error) {
    if (error instanceof ProviderError || error instanceof AppError) return fail(error.code)
    logServerError('[auth] testing the identity provider failed', error, {})
    // The provider's own words stay in the log; a refused token request is nearly always the secret.
    return fail(error instanceof client.ResponseBodyError ? 'sign_on_refused' : 'oidc_failed')
  }
}
