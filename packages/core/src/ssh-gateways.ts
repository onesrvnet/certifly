import { schema } from '@certifly/db'
import { formatAuthorizedKey, isValidDnsName, isValidSourceAddressList, parseIp, verifySshsig } from '@certifly/pki'
import { and, eq, gt, isNull, lt, ne, or } from 'drizzle-orm'
import { eventFor, type NewEvent, recordEvent, withTransaction } from './audit'
import { assertStepUp } from './auth/sessions'
import type { Context } from './context'
import { randomToken, sha256 } from './crypto'
import { byName, type CursorInput, keyset, paged } from './cursor'
import { AuthenticationError, ConflictError, isUniqueViolation, NotFoundError, ValidationError } from './errors'
import { type Actor, authorize, sshGatewayPolicy } from './policies'
import { ensureSshCa } from './ssh-cas'
import { parseSubmittedKey } from './ssh-keys'
import { stripControlCharacters } from './text'

export type SshGatewayRow = typeof schema.sshGateways.$inferSelect

export const GATEWAY_SETUP_TOKEN_PREFIX = 'cfgs_'
export const GATEWAY_ACCESS_TOKEN_PREFIX = 'cfga_'
export const GATEWAY_SETUP_TOKEN_TTL_MS = 24 * 60 * 60 * 1000
export const GATEWAY_ACCESS_TOKEN_TTL_MS = 60 * 60 * 1000
/** How far the clock of a gateway may be off when it signs in. */
export const GATEWAY_CLOCK_SKEW_MS = 2 * 60 * 1000
export const GATEWAY_SIGNATURE_NAMESPACE = 'certifly-gateway@certifly'
/** Apart from port 22, so the server's own sshd stays reachable without the gateway. */
export const GATEWAY_DEFAULT_PORT = 2222
const MAX_SOURCE_ADDRESSES = 20

const subjectOf = (id: string) => ({ type: 'ssh_gateway', id })

/** An audit event for what a gateway did. `user_id` names the person it did it for. */
export function gatewayEvent(gateway: { id: string }, name: string, subject: { type: string; id: string }, data: Record<string, unknown> = {}, ip: string | null = null): NewEvent {
  return { actor_type: 'ssh_gateway', actor_id: gateway.id, name, subject_type: subject.type, subject_id: subject.id, data, ip }
}

// ---------------------------------------------------------------------------------------------
// Managing gateways (admins)

export interface SshGatewayInput {
  name: string
  public_host: string
  public_port?: number
  source_addresses: string[]
}

function checkInput(input: Partial<SshGatewayInput>) {
  const out: Partial<Pick<SshGatewayRow, 'name' | 'public_host' | 'public_port' | 'source_addresses'>> = {}
  if (input.name !== undefined) {
    const name = stripControlCharacters(String(input.name)).trim()
    if (!name || name.length > 100) throw new ValidationError('The name must be 1 to 100 characters')
    out.name = name
  }
  if (input.public_host !== undefined) {
    const host = String(input.public_host).trim().toLowerCase()
    if (!isValidDnsName(host) && parseIp(host) === null) throw new ValidationError('The address must be a DNS name or an IP address', 'invalid_hostname')
    out.public_host = host
  }
  if (input.public_port !== undefined) out.public_port = checkPort(input.public_port)
  if (input.source_addresses !== undefined) {
    const list = [...new Set(input.source_addresses.map((a) => String(a).trim()).filter(Boolean))]
    if (list.length > MAX_SOURCE_ADDRESSES || !isValidSourceAddressList(list)) throw new ValidationError(`Give 1 to ${MAX_SOURCE_ADDRESSES} IP addresses or CIDR ranges the gateway connects from`, 'invalid_source_address')
    out.source_addresses = list
  }
  return out
}

export function checkPort(value: number): number {
  if (!Number.isInteger(value) || value < 1 || value > 65_535) throw new ValidationError('The port must be from 1 to 65535', 'invalid_port')
  return value
}

function nameTaken(error: unknown): never {
  if (isUniqueViolation(error, 'ssh_gateways_name_lower_idx')) throw new ConflictError('Another gateway already has this name', 'gateway_name_taken')
  throw error
}

function newSetupToken() {
  const token = `${GATEWAY_SETUP_TOKEN_PREFIX}${randomToken(30)}`
  return { token, columns: { setup_token_hash: sha256(token), setup_token_expires_at: new Date(Date.now() + GATEWAY_SETUP_TOKEN_TTL_MS), setup_token_used_at: null } }
}

/** Add a gateway. The setup token is returned once; the gateway registers its key with it. */
export async function createSshGateway(ctx: Context, actor: Actor, input: SshGatewayInput): Promise<{ row: SshGatewayRow; token: string }> {
  authorize(sshGatewayPolicy, actor, 'manage', undefined)
  assertStepUp(actor)
  const values = checkInput({ ...input, public_port: input.public_port ?? GATEWAY_DEFAULT_PORT }) as Required<ReturnType<typeof checkInput>>
  const { token, columns } = newSetupToken()
  try {
    return await withTransaction(ctx, async (tx) => {
      await ensureSshCa(ctx, tx, actor)
      const [row] = await tx.insert(schema.sshGateways).values({ ...values, ...columns, created_by_user_id: actor.id }).returning()
      await recordEvent(ctx, eventFor(actor, 'ssh_gateways.create', subjectOf(row!.id), values), tx)
      return { row: row!, token }
    })
  } catch (error) {
    return nameTaken(error)
  }
}

export async function updateSshGateway(ctx: Context, actor: Actor, id: string, input: Partial<SshGatewayInput>): Promise<SshGatewayRow> {
  authorize(sshGatewayPolicy, actor, 'manage', undefined)
  assertStepUp(actor)
  const set = checkInput(input)
  if (!Object.keys(set).length) return loadSshGateway(ctx, id)
  try {
    return await withTransaction(ctx, async (tx) => {
      const [row] = await tx.update(schema.sshGateways).set(set).where(eq(schema.sshGateways.id, id)).returning()
      if (!row) throw new NotFoundError('Gateway not found')
      await recordEvent(ctx, eventFor(actor, 'ssh_gateways.update', subjectOf(id), set), tx)
      return row
    })
  } catch (error) {
    return nameTaken(error)
  }
}

/** A new setup token, to install the gateway again. The current key works until the token is used. */
export async function regenerateGatewaySetupToken(ctx: Context, actor: Actor, id: string): Promise<{ row: SshGatewayRow; token: string }> {
  authorize(sshGatewayPolicy, actor, 'manage', undefined)
  assertStepUp(actor)
  const { token, columns } = newSetupToken()
  return withTransaction(ctx, async (tx) => {
    const [row] = await tx.update(schema.sshGateways).set(columns).where(eq(schema.sshGateways.id, id)).returning()
    if (!row) throw new NotFoundError('Gateway not found')
    await recordEvent(ctx, eventFor(actor, 'ssh_gateways.regenerate_setup_token', subjectOf(id)), tx)
    return { row, token }
  })
}

/**
 * Remove a gateway. Its key and token stop working at once, its host groups have no gateway
 * until another one is chosen, and its sessions count as ended: a gateway that is refused
 * closes its connections.
 */
export async function deleteSshGateway(ctx: Context, actor: Actor, id: string): Promise<void> {
  authorize(sshGatewayPolicy, actor, 'manage', undefined)
  assertStepUp(actor)
  await withTransaction(ctx, async (tx) => {
    const s = schema.sshSessions
    const [gateway] = await tx.select().from(schema.sshGateways).where(eq(schema.sshGateways.id, id)).for('update')
    if (!gateway) throw new NotFoundError('Gateway not found')
    const ended = await tx
      .update(s)
      .set({ status: 'ended', ended_at: new Date(), end_reason: 'gateway_removed' })
      .where(and(eq(s.gateway_id, id), ne(s.status, 'ended'), ne(s.status, 'denied')))
      .returning({ id: s.id })
    await tx.delete(schema.sshGateways).where(eq(schema.sshGateways.id, id))
    await recordEvent(ctx, eventFor(actor, 'ssh_gateways.delete', subjectOf(id), { name: gateway.name, sessions_ended: ended.length }), tx)
  })
}

async function loadSshGateway(ctx: Context, id: string): Promise<SshGatewayRow> {
  const [row] = await ctx.db.select().from(schema.sshGateways).where(eq(schema.sshGateways.id, id))
  if (!row) throw new NotFoundError('Gateway not found')
  return row
}

export async function getSshGateway(ctx: Context, actor: Actor, id: string): Promise<SshGatewayRow> {
  authorize(sshGatewayPolicy, actor, 'read', undefined)
  return loadSshGateway(ctx, id)
}

export async function listSshGateways(ctx: Context, actor: Actor, input: CursorInput) {
  authorize(sshGatewayPolicy, actor, 'read', undefined)
  const g = schema.sshGateways
  const page = keyset(byName(g.name, g.id), input)
  const rows = await ctx.db.select({ cursor_keys: page.keys, gateway: g }).from(g).where(page.where).orderBy(...page.orderBy).limit(page.limit)
  const result = paged(rows, input.limit)
  return { rows: result.rows.map((r) => r.gateway), next_cursor: result.next_cursor }
}

// ---------------------------------------------------------------------------------------------
// The gateway itself (setup token, then its own key)

/** What the gateway signs to sign in. It names this instance, so another one cannot reuse it. */
export const gatewaySignInStatement = (audience: string, gateway_id: string, timestamp: number) => `certifly gateway sign-in\n${audience}\n${gateway_id}\n${timestamp}`

const audienceOf = (ctx: Context) => ctx.base_url.replace(/\/$/, '')

export interface EnrollGatewayInput {
  token: string
  /** The Ed25519 key the gateway will sign in with. */
  public_key: string
  /** The host key it shows to people. */
  host_public_key: string
  version?: string
  ip?: string | null
}

/**
 * A gateway registers its key with its setup token. Repeating the call with the same key works,
 * so a lost answer does not cost the token; a second key is refused.
 */
export async function enrollSshGateway(ctx: Context, input: EnrollGatewayInput): Promise<{ gateway: SshGatewayRow; audience: string }> {
  const invalid = () => new AuthenticationError('The setup token is not valid', 'invalid_token')
  const token = String(input.token ?? '')
  if (!token.startsWith(GATEWAY_SETUP_TOKEN_PREFIX)) throw invalid()
  const key = await parseSubmittedKey(input.public_key)
  if (key.family !== 'ed25519') throw new ValidationError('The gateway key must be an Ed25519 key', 'ssh_key_type')
  const public_key = formatAuthorizedKey(key, '')
  const host_public_key = formatAuthorizedKey(await parseSubmittedKey(input.host_public_key), '')
  const version = stripControlCharacters(String(input.version ?? '')).trim().slice(0, 50) || null
  return withTransaction(ctx, async (tx) => {
    const g = schema.sshGateways
    const [row] = await tx.select().from(g).where(eq(g.setup_token_hash, sha256(token))).for('update')
    if (!row || !row.setup_token_expires_at || row.setup_token_expires_at <= new Date()) throw invalid()
    if (row.setup_token_used_at) {
      if (row.public_key !== public_key) throw invalid()
      return { gateway: row, audience: audienceOf(ctx) }
    }
    const [updated] = await tx
      .update(g)
      .set({ public_key, host_public_key, version, setup_token_used_at: new Date(), last_statement_at: null, access_token_hash: null, access_token_expires_at: null })
      .where(eq(g.id, row.id))
      .returning()
    await recordEvent(ctx, gatewayEvent(row, 'ssh_gateways.enroll', subjectOf(row.id), { fingerprint: key.fingerprint, replaced: row.public_key !== null }, input.ip ?? null), tx)
    return { gateway: updated!, audience: audienceOf(ctx) }
  })
}

/**
 * Trade a statement signed with the gateway's key for an access token. Statements are good for a
 * few minutes and must each be newer than the last one, so a copied one is worthless. A new
 * token replaces the previous one.
 */
export async function signInSshGateway(ctx: Context, input: { gateway_id: string; timestamp: number; signature: string }) {
  const refused = () => new AuthenticationError('The gateway could not be verified', 'gateway_not_verified')
  const now = Date.now()
  if (!Number.isSafeInteger(input.timestamp) || Math.abs(now - input.timestamp) > GATEWAY_CLOCK_SKEW_MS) {
    throw new AuthenticationError('The gateway clock is off by more than two minutes', 'gateway_clock_skew')
  }
  const g = schema.sshGateways
  const [gateway] = await ctx.db.select().from(g).where(eq(g.id, input.gateway_id))
  if (!gateway?.public_key) throw refused()
  try {
    const message = new TextEncoder().encode(gatewaySignInStatement(audienceOf(ctx), gateway.id, input.timestamp))
    const { public_key } = await verifySshsig(String(input.signature ?? ''), message, GATEWAY_SIGNATURE_NAMESPACE)
    if (formatAuthorizedKey(public_key, '') !== gateway.public_key) throw refused()
  } catch {
    throw refused()
  }
  const access_token = `${GATEWAY_ACCESS_TOKEN_PREFIX}${randomToken(30)}`
  const expires_at = new Date(now + GATEWAY_ACCESS_TOKEN_TTL_MS)
  const at = new Date(input.timestamp)
  const [row] = await ctx.db
    .update(g)
    .set({ access_token_hash: sha256(access_token), access_token_expires_at: expires_at, last_statement_at: at, last_seen_at: new Date(now) })
    // The key again: it may have been replaced since it was read.
    .where(and(eq(g.id, gateway.id), eq(g.public_key, gateway.public_key), or(isNull(g.last_statement_at), lt(g.last_statement_at, at))))
    .returning({ id: g.id })
  if (!row) throw refused()
  return { access_token, expires_at }
}

/** The gateway behind an access token, or null. */
export async function getGatewayByToken(ctx: Context, token: string): Promise<SshGatewayRow | null> {
  if (!token.startsWith(GATEWAY_ACCESS_TOKEN_PREFIX)) return null
  const g = schema.sshGateways
  const [row] = await ctx.db.select().from(g).where(and(eq(g.access_token_hash, sha256(token)), gt(g.access_token_expires_at, new Date())))
  return row ?? null
}
