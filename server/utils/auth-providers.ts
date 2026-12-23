import type { H3Event } from 'h3'
import * as client from 'openid-client'
import type { SigninProfile } from '@certifly/core/auth/provision'
import { ValidationError } from '@certifly/core/errors'
import type { ActiveSignOn, SignOnConfig } from '@certifly/core/sign-on'

/** Why an external sign-in was refused; shown on the sign-in page as `?error=`. */
export class ProviderError extends Error {
  constructor(readonly code: string) {
    super(code)
  }
}

/** The settings page a test sign-in comes back to. */
export const SIGN_ON_PAGE = '/settings/sign-on'

const discover = (config: SignOnConfig) => client.discovery(new URL(config.issuer), config.client_id, config.client_secret)

let known: { key: string; configuration: Promise<client.Configuration> } | undefined

/** The provider's discovery document, fetched once per process and provider, and again after a failure. */
export function oidcConfiguration(config: SignOnConfig) {
  const key = JSON.stringify([config.issuer, config.client_id, config.client_secret])
  if (known?.key === key) return known.configuration
  const configuration = discover(config).catch((error) => {
    if (known?.key === key) known = undefined
    throw error
  })
  known = { key, configuration }
  return configuration
}

/** Check that the provider's configuration can be read, for an admin who has just entered it. */
export async function reachProvider(config: SignOnConfig): Promise<void> {
  await discover(config).catch((error) => {
    logServerError('[auth] looking up the identity provider failed', error, {})
    throw new ValidationError("The provider's configuration cannot be read. Check the issuer URL.", 'sign_on_unreachable')
  })
}

/** Send the browser to the provider. What `flow` carries comes back in the callback. */
export async function startOidcFlow(event: H3Event, config: SignOnConfig, flow: Omit<AuthFlow, 'codeVerifier' | 'state'>, extra: Record<string, string> = {}) {
  const codeVerifier = client.randomPKCECodeVerifier()
  const state = client.randomState()
  // Every field is named, to drop what an abandoned flow may have left in the cookie.
  await (await authFlowSession(event)).update({ setupToken: undefined, return_to: undefined, reauth: undefined, test: undefined, ...flow, codeVerifier, state })
  const url = client.buildAuthorizationUrl(await oidcConfiguration(config), {
    redirect_uri: oidcCallbackUrl(),
    scope: config.scopes,
    code_challenge: await client.calculatePKCECodeChallenge(codeVerifier),
    code_challenge_method: 'S256',
    state,
    ...extra,
  })
  return sendRedirect(event, url.toString())
}

/**
 * The verified identity behind an ID token. The provider must vouch for the email address
 * (`email_verified: true`): anyone who can register an unverified address at the provider
 * could otherwise sign in as its owner. An admin can vouch for the provider instead (`trust_email`).
 */
export function oidcProfile(claims: client.IDToken | undefined, config: Pick<ActiveSignOn, 'provider' | 'groups_claim' | 'trust_email'>): SigninProfile {
  if (!claims) throw new ProviderError('oidc_failed')
  const email = typeof claims.email === 'string' ? claims.email : undefined
  // Trusting the provider covers a claim it leaves out, never one that says the address is unconfirmed.
  const verified = claims.email_verified === true || (config.trust_email && claims.email_verified === undefined)
  if (!email || !verified) throw new ProviderError('oidc_email')
  return {
    email,
    name: typeof claims.name === 'string' ? claims.name : undefined,
    identity: { provider: config.provider, subject: claims.sub },
    groups: oidcGroups(claims, config.groups_claim),
  }
}

/**
 * The group names in the claim `name`, or undefined when none is configured
 * or the ID token has no such claim (then memberships are left as they are). A claim that is
 * present but not a list of strings counts as an empty list.
 */
export function oidcGroups(claims: client.IDToken, name: string | null): string[] | undefined {
  if (!name || !(name in claims)) return undefined
  const value = (claims as Record<string, unknown>)[name]
  const list = Array.isArray(value) ? value : typeof value === 'string' ? value.split(/[,\s]+/) : []
  return list.filter((g): g is string => typeof g === 'string' && g.length > 0)
}

interface AuthFlow {
  codeVerifier?: string
  state?: string
  /** The setup token the person presented, for the first sign-in on an empty instance. */
  setupToken?: string
  /** App page a sign-in goes on to. */
  return_to?: string
  /** Set when the flow re-authenticates a signed-in session instead of signing in. */
  reauth?: {
    session_id: string
    /** App page to return to afterwards. */
    return_to: string
    /** When the redirect to the provider started (epoch ms); its sign-in must be newer. */
    started_at: number
  }
  /** Set when an admin tries out a provider they have just entered. */
  test?: { id: string; session_id: string }
}

/** Short-lived state of a running provider sign-in. */
export function authFlowSession(event: H3Event) {
  const config = env()
  return useSession<AuthFlow>(event, {
    name: 'certifly_auth_flow',
    password: config.SECRET_KEY,
    maxAge: 10 * 60,
    cookie: {
      httpOnly: true,
      sameSite: 'lax',
      secure: config.URL.startsWith('https://'),
      path: '/auth',
    },
  })
}

/** Where the provider sends people back; register this as the redirect URI. */
export const oidcCallbackUrl = () => new URL('/auth/oidc/callback', env().URL).toString()

/**
 * A path inside this app to send someone back to, or `/`. Anything that could point at
 * another site (`//evil.example`, `/\\evil.example`, a full URL) falls back to `/`.
 */
export function safeReturnPath(value: unknown): string {
  if (typeof value !== 'string' || !value.startsWith('/') || value.startsWith('//') || value.includes('\\')) return '/'
  // Resolving against a dummy origin catches anything that would leave it.
  const url = new URL(value, 'http://certifly.invalid')
  return url.origin === 'http://certifly.invalid' ? `${url.pathname}${url.search}${url.hash}` : '/'
}

/** `path` with `?name=value` added, keeping its other query parameters. */
export function withQuery(path: string, name: string, value: string): string {
  const url = new URL(path, 'http://certifly.invalid')
  url.searchParams.set(name, value)
  return `${url.pathname}${url.search}${url.hash}`
}
