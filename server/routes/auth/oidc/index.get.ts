import { activeSignOn } from '@certifly/core/sign-on'

/**
 * Start signing in with the configured OpenID Connect provider (authorization code flow
 * with PKCE). `?setup_token=` carries the setup token for the first sign-in on an empty instance,
 * `?redirect=` the page to go on to.
 */
export default defineEventHandler(async (event) => {
  const config = await activeSignOn(useContext())
  if (!config) throw createError({ statusCode: 404 })
  await limit(event, 'signinRequest', clientIp(event))
  const query = getQuery(event)
  const setupToken = typeof query.setup_token === 'string' ? query.setup_token : undefined
  return startOidcFlow(event, config, { setupToken, return_to: safeReturnPath(query.redirect) })
})
