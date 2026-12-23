import { type Database, schema } from '@certifly/db'
import { isValidDnsName } from '@certifly/pki'
import { and, eq, isNull, sql } from 'drizzle-orm'
import { eventFor, recordEvent, withTransaction } from './audit'
import { assertStepUp } from './auth/sessions'
import type { Context } from './context'
import { decryptSecret, encryptSecret } from './crypto'
import { AuthenticationError, ConflictError, ValidationError } from './errors'
import { type Actor, authorize, settingsPolicy } from './policies'
import { setSetting, SIGN_ON_DRAFT_SETTING, SIGN_ON_SETTING } from './settings'

/** Who without an account may get one by signing in with the provider. */
export type SignOnJoin = 'invited' | 'everyone'

/** An OpenID Connect provider people sign in with. */
export interface SignOnConfig {
  issuer: string
  client_id: string
  client_secret: string
  display_name: string
  scopes: string
  /** ID token claim with the person's groups; null leaves memberships alone. */
  groups_claim: string | null
  /**
   * Accept addresses the provider says nothing about. Only safe where people cannot choose their own
   * address: whoever arrives with a colleague's address signs in as that colleague.
   */
  trust_email: boolean
  join: SignOnJoin
  /** With `everyone`: only these email domains. Empty for any. */
  domains: string[]
}

export type ActiveSignOn = SignOnConfig & {
  source: 'env' | 'stored'
  /**
   * What linked identities are stored under. Subjects are only unique per issuer, so each issuer
   * set up in the browser has its own: after a switch, a subject of the new provider can never
   * match an account that was linked with the old one.
   */
  provider: string
}

interface Stored extends Omit<SignOnConfig, 'client_secret'> {
  client_secret_enc: string
}

interface Draft extends Stored {
  id: string
  user_id: string
  created_at: string
}

export interface SignOnInput extends Omit<SignOnConfig, 'client_secret'> {
  /** Left out: keep the one entered before, as long as issuer and client stay the same. */
  client_secret?: string
}

type Shown = Omit<SignOnConfig, 'client_secret'>

export interface SignOnSettings {
  /** `env` (set in the environment) wins over `stored`. */
  source: 'env' | 'stored' | 'none'
  config: Shown | null
  /** What this admin entered last when its test sign-in has not worked yet. */
  draft: Shown | null
  /** Active people who could not sign in any more without the provider. */
  dependent_users: number
}

/** How long a test sign-in may take. */
const DRAFT_MS = 10 * 60_000
/** Fields the provider is asked with: when one changes, a sign-in has to prove that it works. */
const TESTED = ['issuer', 'client_id', 'scopes', 'groups_claim', 'trust_email'] as const

async function readRow<T>(db: Database, key: string): Promise<T | null> {
  const [row] = await db.select().from(schema.instanceSettings).where(eq(schema.instanceSettings.key, key))
  return (row?.value as T | undefined) ?? null
}

function decrypted(ctx: Context, { client_secret_enc, ...rest }: Stored): SignOnConfig | null {
  try {
    return { ...rest, client_secret: decryptSecret(ctx.secret_key, client_secret_enc) }
  } catch {
    // Encrypted with another SECRET_KEY. Counted as not set up, so other ways to sign in keep working.
    console.error('[auth] the stored client secret cannot be read with this SECRET_KEY; set up single sign-on again')
    return null
  }
}

/** The provider people sign in with now, or null. Read on every use, so all processes see a change at once. */
export async function activeSignOn(ctx: Context): Promise<ActiveSignOn | null> {
  if (ctx.sign_on_env) return { ...ctx.sign_on_env, source: 'env', provider: 'oidc' }
  const stored = await readRow<Stored>(ctx.db, SIGN_ON_SETTING)
  const config = stored && decrypted(ctx, stored)
  return config && { ...config, source: 'stored', provider: `oidc:${config.issuer}` }
}

/** Whether someone nobody invited may get an account with this (verified) email address. */
export function mayJoin(config: Pick<SignOnConfig, 'join' | 'domains'>, email: string): boolean {
  if (config.join !== 'everyone') return false
  return !config.domains.length || config.domains.includes(email.slice(email.lastIndexOf('@') + 1).toLowerCase())
}

const shown = ({ issuer, client_id, display_name, scopes, groups_claim, trust_email, join, domains }: Shown): Shown => ({ issuer, client_id, display_name, scopes, groups_claim, trust_email, join, domains })

async function draftOf(ctx: Context, actor: Actor): Promise<Draft | null> {
  const draft = await readRow<Draft>(ctx.db, SIGN_ON_DRAFT_SETTING)
  return draft && draft.user_id === actor.id && Date.now() - Date.parse(draft.created_at) < DRAFT_MS ? draft : null
}

/** How single sign-on is set up, never with the client secret. Admins only. */
export async function getSignOnSettings(ctx: Context, actor: Actor): Promise<SignOnSettings> {
  authorize(settingsPolicy, actor, 'read', undefined)
  const active = await activeSignOn(ctx)
  const draft = active?.source === 'env' ? null : await draftOf(ctx, actor)
  const [count] = active ? await ctx.db.select({ n: sql<number>`count(*)::int` }).from(schema.users).where(await dependsOnProvider(ctx)) : []
  return { source: active?.source ?? 'none', config: active && shown(active), draft: draft && shown(draft), dependent_users: count?.n ?? 0 }
}

/**
 * Change single sign-on. A change of the provider itself is only kept as a draft: it counts once
 * the admin has signed in with it (`finishSignOnTest`), so a typo cannot stop anyone's sign-in.
 * The answer is that draft's id, or null when the change needed no test and is stored. `reach`
 * looks the provider up and throws when it cannot be used. Admins only, recently re-authenticated.
 */
export async function updateSignOn(ctx: Context, actor: Actor, input: SignOnInput, reach: (config: SignOnConfig) => Promise<unknown>): Promise<string | null> {
  assertMayChange(ctx, actor)
  const active = await activeSignOn(ctx)
  const config = await complete(ctx, actor, input, active)
  const { client_secret, ...rest } = config
  const value: Stored = { ...rest, client_secret_enc: encryptSecret(ctx.secret_key, client_secret) }
  if (active && active.client_secret === client_secret && TESTED.every((field) => active[field] === config[field])) {
    await setSetting(ctx, actor, SIGN_ON_SETTING, value)
    await ctx.db.delete(schema.instanceSettings).where(eq(schema.instanceSettings.key, SIGN_ON_DRAFT_SETTING))
    return null
  }
  await reach(config)
  const draft: Draft = { ...value, id: crypto.randomUUID(), user_id: actor.id, created_at: new Date().toISOString() }
  await ctx.db.insert(schema.instanceSettings).values({ key: SIGN_ON_DRAFT_SETTING, value: draft }).onConflictDoUpdate({ target: schema.instanceSettings.key, set: { value: draft } })
  return draft.id
}

/** The settings a test sign-in runs with. Only for the admin who entered them, for ten minutes. */
export async function signOnDraft(ctx: Context, actor: Actor, id: string): Promise<SignOnConfig> {
  authorize(settingsPolicy, actor, 'update', undefined)
  const draft = await draftOf(ctx, actor)
  const config = draft?.id === id && !ctx.sign_on_env ? decrypted(ctx, draft) : null
  if (!config) throw new AuthenticationError('This test has expired. Start it again.', 'sign_on_test_expired')
  return config
}

/** Put the tested settings to use. Call it only after a sign-in with exactly this draft worked. */
export async function finishSignOnTest(ctx: Context, actor: Actor, id: string): Promise<void> {
  await signOnDraft(ctx, actor, id)
  const { id: _id, user_id: _user, created_at: _at, ...value } = (await draftOf(ctx, actor))!
  await withTransaction(ctx, async (tx) => {
    // Another test may have replaced the draft in the meantime.
    const [used] = await tx
      .delete(schema.instanceSettings)
      .where(and(eq(schema.instanceSettings.key, SIGN_ON_DRAFT_SETTING), sql`${schema.instanceSettings.value}->>'id' = ${id}`))
      .returning()
    if (!used) throw new AuthenticationError('This test has expired. Start it again.', 'sign_on_test_expired')
    await tx.insert(schema.instanceSettings).values({ key: SIGN_ON_SETTING, value }).onConflictDoUpdate({ target: schema.instanceSettings.key, set: { value } })
    await recordEvent(ctx, eventFor(actor, 'settings.update', undefined, { key: SIGN_ON_SETTING }), tx)
  })
}

/** Remove the stored provider. Refused for an admin who could not sign in again without it. */
export async function deleteSignOn(ctx: Context, actor: Actor): Promise<void> {
  assertMayChange(ctx, actor)
  const [self] = await ctx.db.select({ id: schema.users.id }).from(schema.users).where(and(eq(schema.users.id, actor.id), await dependsOnProvider(ctx)))
  if (self) throw new ConflictError('You can only sign in with this provider. Add a passkey first.', 'sign_on_needed_to_sign_in')
  await setSetting(ctx, actor, SIGN_ON_SETTING, null)
}

function assertMayChange(ctx: Context, actor: Actor) {
  authorize(settingsPolicy, actor, 'update', undefined)
  assertStepUp(actor)
  if (ctx.sign_on_env) throw new ConflictError('Single sign-on is set in the environment of the server', 'sign_on_set_in_env')
}

/**
 * Check the input and fill in the secret when none was entered. Only for the same issuer and
 * client: otherwise pointing the settings at another provider would hand it the secret.
 */
async function complete(ctx: Context, actor: Actor, input: SignOnInput, active: SignOnConfig | null): Promise<SignOnConfig> {
  const scopes = [...new Set(input.scopes.split(/[\s,]+/).filter(Boolean))]
  if (!scopes.includes('openid')) scopes.unshift('openid')
  const domains = [...new Set(input.domains.map((domain) => domain.trim().toLowerCase().replace(/^@/, '').replace(/\.$/, '')))]
  if (domains.some((domain) => !isValidDnsName(domain))) throw new ValidationError('Enter plain domain names, such as example.com', 'invalid_domain')
  const base = {
    issuer: input.issuer.trim(),
    client_id: input.client_id.trim(),
    display_name: input.display_name.trim() || 'SSO',
    scopes: scopes.join(' '),
    groups_claim: input.groups_claim?.trim() || null,
    trust_email: input.trust_email,
    join: input.join,
    domains: input.join === 'everyone' ? domains : [],
  }
  if (input.client_secret) return { ...base, client_secret: input.client_secret }
  const draft = await draftOf(ctx, actor)
  const known = [draft && decrypted(ctx, draft), active].find((config) => config && config.issuer === base.issuer && config.client_id === base.client_id)
  if (!known) throw new ValidationError('Enter the client secret for this provider', 'sign_on_secret_required')
  return { ...base, client_secret: known.client_secret }
}

/** Active people without a passkey, on an instance that cannot send sign-in codes. */
async function dependsOnProvider(ctx: Context) {
  const { users, passkeys } = schema
  if (await ctx.mailer.delivers()) return sql`false`
  return and(isNull(users.deleted_at), sql`not exists (select 1 from ${passkeys} where ${passkeys.user_id} = ${users.id})`)
}
