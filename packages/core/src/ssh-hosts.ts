import { schema, type Transaction } from '@certifly/db'
import { isValidDnsName, parseIp } from '@certifly/pki'
import { and, eq, gt, ilike, isNull, ne, or, sql } from 'drizzle-orm'
import { eventFor, recordEvent, withTransaction } from './audit'
import { assertStepUp } from './auth/sessions'
import type { Context } from './context'
import { randomToken, sha256 } from './crypto'
import { byName, type CursorInput, keyset, paged } from './cursor'
import { AuthenticationError, ConflictError, isUniqueViolation, NotFoundError, ValidationError } from './errors'
import { type Actor, authorize, sshHostGroupPolicy, sshHostPolicy, sshJoinTokenPolicy } from './policies'
import { parseSubmittedKey, plainKeyLine } from './ssh-keys'
import { loadSshHostGroup, matchesHostPatterns } from './ssh-host-groups'
import { checkPort } from './ssh-gateways'
import { hasControlCharacters } from './text'

export type SshHostRow = typeof schema.sshHosts.$inferSelect
export type SshJoinTokenRow = typeof schema.sshJoinTokens.$inferSelect

export const JOIN_TOKEN_PREFIX = 'cfj_'
export const JOIN_TOKEN_DEFAULT_TTL_SECONDS = 24 * 3600
export const JOIN_TOKEN_MAX_TTL_SECONDS = 7 * 24 * 3600
const MAX_HOSTNAMES = 20
const MAX_HOST_KEYS = 10
const MAX_SYSTEM_ACCOUNTS = 500

const hostSubject = (id: string) => ({ type: 'ssh_host', id })

const textArray = (list: readonly string[]) => sql`array[${sql.join(list.map((n) => sql`${n}`), sql`, `)}]::text[]`
const sameList = (a: readonly string[], b: readonly string[]) => a.length === b.length && a.every((v) => b.includes(v))

// ---------------------------------------------------------------------------------------------
// Input checks

function checkHostnames(list: readonly string[] | undefined, patterns: readonly string[]): string[] {
  const names = [...new Set((list ?? []).map((n) => String(n).trim().toLowerCase()).filter(Boolean))]
  if (!names.length || names.length > MAX_HOSTNAMES) throw new ValidationError(`Give 1 to ${MAX_HOSTNAMES} host names`, 'invalid_hostname')
  for (const name of names) {
    if (!isValidDnsName(name) && parseIp(name) === null) throw new ValidationError(`Not a valid host name: ${name.slice(0, 80)}`, 'invalid_hostname')
    if (!matchesHostPatterns(name, patterns)) throw new ValidationError(`The host name ${name} does not match this host group's patterns`, 'host_name_not_allowed')
  }
  return names
}

async function checkHostKeys(list: readonly string[] | undefined) {
  const keys = []
  const seen = new Set<string>()
  for (const line of list ?? []) {
    const key = await parseSubmittedKey(line)
    if (seen.has(key.fingerprint)) continue
    seen.add(key.fingerprint)
    keys.push(key)
  }
  if (!keys.length || keys.length > MAX_HOST_KEYS) throw new ValidationError(`Give 1 to ${MAX_HOST_KEYS} host keys`, 'invalid_host_keys')
  return keys
}

function checkName(name: string): string {
  const value = String(name ?? '').trim()
  if (!value || value.length > 253) throw new ValidationError('The name must be 1 to 253 characters')
  if (hasControlCharacters(value)) throw new ValidationError('The name may not contain line breaks or control characters')
  return value
}

function checkAddress(value: string | null): string | null {
  const address = value === null ? '' : String(value).trim().toLowerCase()
  if (!address) return null
  if (!isValidDnsName(address) && parseIp(address) === null) throw new ValidationError('The address must be a DNS name or an IP address', 'invalid_hostname')
  return address
}

/**
 * People ask the gateway for a host by its name, so no two hosts share one, whatever their host
 * groups. The lock serialises
 * the check with the insert or update that follows; it is released when the transaction ends.
 */
async function assertHostnamesFree(tx: Transaction, hostnames: string[], except: string | null) {
  await tx.execute(sql`select pg_advisory_xact_lock(hashtext('certifly.ssh_hosts.hostnames'))`)
  const h = schema.sshHosts
  const [other] = await tx
    .select({ hostnames: h.hostnames })
    .from(h)
    .where(and(sql`${h.hostnames} && ${textArray(hostnames)}`, except ? ne(h.id, except) : undefined))
    .limit(1)
  if (!other) return
  const taken = hostnames.find((n) => other.hostnames.includes(n)) ?? hostnames[0]!
  throw new ConflictError(`Another host already uses the name ${taken}`, 'hostname_taken')
}

function nameTaken(error: unknown): never {
  if (isUniqueViolation(error, 'ssh_hosts_name_lower_idx')) throw new ConflictError('Another host already has this name', 'host_name_taken')
  throw error
}

// ---------------------------------------------------------------------------------------------
// Join tokens

export interface CreateJoinTokenInput {
  host_group_id: string
  label?: string
  ttl_seconds?: number
}

/** A new single-use token for enrolling a host into a host group. Returned once; only its hash is kept. */
export async function createJoinToken(ctx: Context, actor: Actor, input: CreateJoinTokenInput): Promise<{ row: SshJoinTokenRow; token: string }> {
  authorize(sshJoinTokenPolicy, actor, 'create', undefined)
  assertStepUp(actor)
  const ttl = input.ttl_seconds ?? JOIN_TOKEN_DEFAULT_TTL_SECONDS
  if (!Number.isInteger(ttl) || ttl < 60 || ttl > JOIN_TOKEN_MAX_TTL_SECONDS) throw new ValidationError(`ttl_seconds must be from 60 to ${JOIN_TOKEN_MAX_TTL_SECONDS}`, 'invalid_ttl')
  const label = String(input.label ?? '').trim().slice(0, 100)
  const token = `${JOIN_TOKEN_PREFIX}${randomToken(30)}`
  return withTransaction(ctx, async (tx) => {
    await loadSshHostGroup(tx, input.host_group_id)
    const [row] = await tx
      .insert(schema.sshJoinTokens)
      .values({ host_group_id: input.host_group_id, label, token_hash: sha256(token), last4: token.slice(-4), expires_at: new Date(Date.now() + ttl * 1000), created_by_user_id: actor.id })
      .returning()
    await recordEvent(ctx, eventFor(actor, 'ssh_join_tokens.create', { type: 'ssh_join_token', id: row!.id }, { host_group_id: input.host_group_id, label, expires_at: row!.expires_at.toISOString() }), tx)
    return { row: row!, token }
  })
}

export type SshJoinTokenListRow = SshJoinTokenRow & { host_group: { id: string; slug: string; name: string }; host: { id: string; name: string } | null; created_by: { id: string; name: string } | null }

export async function listJoinTokens(ctx: Context, actor: Actor, input: CursorInput & { host_group_id?: string; status?: 'open' | 'used' | 'expired' }) {
  authorize(sshJoinTokenPolicy, actor, 'read', undefined)
  const t = schema.sshJoinTokens
  const now = new Date()
  const page = keyset(
    [
      { expr: t.created_at, type: 'timestamptz', direction: 'desc' },
      { expr: t.id, type: 'uuid', direction: 'desc' },
    ],
    input,
  )
  const rows = await ctx.db
    .select({
      cursor_keys: page.keys,
      token: t,
      host_group: { id: schema.sshHostGroups.id, slug: schema.sshHostGroups.slug, name: schema.sshHostGroups.name },
      host: { id: schema.sshHosts.id, name: schema.sshHosts.name },
      created_by: { id: schema.users.id, name: schema.users.name },
    })
    .from(t)
    .innerJoin(schema.sshHostGroups, eq(schema.sshHostGroups.id, t.host_group_id))
    .leftJoin(schema.sshHosts, eq(schema.sshHosts.id, t.host_id))
    .leftJoin(schema.users, eq(schema.users.id, t.created_by_user_id))
    .where(
      and(
        input.host_group_id ? eq(t.host_group_id, input.host_group_id) : undefined,
        input.status === 'used' ? sql`${t.used_at} is not null` : undefined,
        input.status === 'open' ? and(isNull(t.used_at), gt(t.expires_at, now)) : undefined,
        input.status === 'expired' ? and(isNull(t.used_at), sql`${t.expires_at} <= ${now.toISOString()}::timestamptz`) : undefined,
        page.where,
      ),
    )
    .orderBy(...page.orderBy)
    .limit(page.limit)
  const result = paged(rows, input.limit)
  return { rows: result.rows.map((r): SshJoinTokenListRow => ({ ...r.token, host_group: r.host_group, host: r.host?.id ? r.host : null, created_by: r.created_by?.id ? r.created_by : null })), next_cursor: result.next_cursor }
}

export async function deleteJoinToken(ctx: Context, actor: Actor, id: string): Promise<void> {
  authorize(sshJoinTokenPolicy, actor, 'delete', undefined)
  await withTransaction(ctx, async (tx) => {
    const [row] = await tx.delete(schema.sshJoinTokens).where(eq(schema.sshJoinTokens.id, id)).returning()
    if (!row) throw new NotFoundError('Join token not found')
    await recordEvent(ctx, eventFor(actor, 'ssh_join_tokens.delete', { type: 'ssh_join_token', id }, { host_group_id: row.host_group_id, used: row.used_at !== null }), tx)
  })
}

// ---------------------------------------------------------------------------------------------
// Joining (no sign-in: the token is the credential)

export interface JoinHostInput {
  token: string
  hostnames: string[]
  public_keys: string[]
  /** Where the gateway connects to; the first host name when left out. */
  address?: string | null
  port?: number
  system_accounts?: string[]
  ip?: string | null
}

export type JoinedHost = { host: SshHostRow; host_group: { id: string; slug: string; name: string } }

/** Account names as a passwd file has them. Odd ones are dropped: they cannot equal a username. */
const checkAccounts = (list: readonly string[] | undefined) =>
  [...new Set((list ?? []).map((a) => String(a).trim()).filter((a) => /^[A-Za-z0-9_][A-Za-z0-9_.-]{0,31}$/.test(a)))].sort().slice(0, MAX_SYSTEM_ACCOUNTS)

/**
 * A host registers itself with a join token, after its sshd was set up. The token is spent and
 * the host's public keys are the ones the gateway expects from then on. The names must match
 * the host group's patterns.
 *
 * Repeating the call with the same token and keys answers the same, so a lost answer does not
 * cost the token. So does a new token on a host that is registered with these names and keys in
 * this host group. A host that got new keys has to be removed in certifly first.
 */
export async function joinSshHost(ctx: Context, input: JoinHostInput): Promise<JoinedHost> {
  const invalid = () => new AuthenticationError('The join token is not valid', 'invalid_token')
  const token = String(input.token ?? '')
  if (!token.startsWith(JOIN_TOKEN_PREFIX)) throw invalid()
  const public_keys = (await checkHostKeys(input.public_keys)).map(plainKeyLine)
  const h = schema.sshHosts
  try {
    return await withTransaction(ctx, async (tx) => {
      const [row] = await tx.select().from(schema.sshJoinTokens).where(eq(schema.sshJoinTokens.token_hash, sha256(token))).for('update')
      if (!row || row.expires_at <= new Date()) throw invalid()
      const group = await loadSshHostGroup(tx, row.host_group_id)
      const host_group = { id: group.id, slug: group.slug, name: group.name }
      if (row.used_at) {
        const [host] = row.host_id ? await tx.select().from(h).where(eq(h.id, row.host_id)) : []
        if (!host || !sameList(host.public_keys, public_keys)) throw invalid()
        return { host, host_group }
      }
      const hostnames = checkHostnames(input.hostnames, group.host_patterns)
      const values = { address: checkAddress(input.address ?? null), port: checkPort(input.port ?? 22), system_accounts: checkAccounts(input.system_accounts) }
      const [same] = await tx.select().from(h).where(and(eq(h.host_group_id, group.id), sql`${h.hostnames} && ${textArray(hostnames)}`)).for('update')
      let host: SshHostRow
      if (same && sameList(same.public_keys, public_keys)) {
        await assertHostnamesFree(tx, hostnames, same.id)
        host = (await tx.update(h).set({ ...values, hostnames }).where(eq(h.id, same.id)).returning())[0]!
      } else {
        await assertHostnamesFree(tx, hostnames, null)
        host = (await tx.insert(h).values({ ...values, name: hostnames[0]!, host_group_id: group.id, hostnames, public_keys, created_by_user_id: row.created_by_user_id }).returning())[0]!
      }
      await tx.update(schema.sshJoinTokens).set({ used_at: new Date(), host_id: host.id }).where(eq(schema.sshJoinTokens.id, row.id))
      await recordEvent(
        ctx,
        { actor_type: 'ssh_host', actor_id: host.id, name: 'ssh_hosts.join', subject_type: 'ssh_host', subject_id: host.id, data: { host_group_id: group.id, join_token_id: row.id, hostnames, address: values.address, port: values.port }, ip: input.ip ?? null },
        tx,
      )
      return { host, host_group }
    })
  } catch (error) {
    return nameTaken(error)
  }
}

// ---------------------------------------------------------------------------------------------
// The registry (operators and admins)

export interface SshHostInput {
  name?: string
  host_group_id?: string
  hostnames?: string[]
  public_keys?: string[]
  /** Where the gateway connects to; the first host name when null. */
  address?: string | null
  port?: number
  /** Overrides the host group's recording setting; null follows it. */
  record_sessions?: boolean | null
}

/** Add a host by hand. */
export async function createSshHost(ctx: Context, actor: Actor, input: Required<Pick<SshHostInput, 'host_group_id' | 'hostnames' | 'public_keys'>> & Pick<SshHostInput, 'name' | 'address' | 'port'>): Promise<SshHostRow> {
  authorize(sshHostPolicy, actor, 'manage', undefined)
  try {
    return await withTransaction(ctx, async (tx) => {
      const group = await loadSshHostGroup(tx, input.host_group_id)
      const hostnames = checkHostnames(input.hostnames, group.host_patterns)
      const keys = await checkHostKeys(input.public_keys)
      await assertHostnamesFree(tx, hostnames, null)
      const name = input.name !== undefined ? checkName(input.name) : hostnames[0]!
      const address = checkAddress(input.address ?? null)
      const port = checkPort(input.port ?? 22)
      const [row] = await tx
        .insert(schema.sshHosts)
        .values({ name, host_group_id: group.id, hostnames, address, port, public_keys: keys.map(plainKeyLine), created_by_user_id: actor.id })
        .returning()
      await recordEvent(ctx, eventFor(actor, 'ssh_hosts.create', hostSubject(row!.id), { host_group_id: group.id, hostnames }), tx)
      return row!
    })
  } catch (error) {
    return nameTaken(error)
  }
}

/** Change a host. The gateway uses the new values for the next session. */
export async function updateSshHost(ctx: Context, actor: Actor, id: string, input: SshHostInput): Promise<SshHostRow> {
  authorize(sshHostPolicy, actor, 'manage', undefined)
  try {
    return await withTransaction(ctx, async (tx) => {
      const [current] = await tx.select().from(schema.sshHosts).where(eq(schema.sshHosts.id, id)).for('update')
      if (!current) throw new NotFoundError('Host not found')
      const group = await loadSshHostGroup(tx, input.host_group_id ?? current.host_group_id)
      const set: Partial<typeof schema.sshHosts.$inferInsert> = {}
      if (input.name !== undefined) set.name = checkName(input.name)
      if (input.address !== undefined) set.address = checkAddress(input.address)
      if (input.port !== undefined) set.port = checkPort(input.port)
      if (input.record_sessions !== undefined && input.record_sessions !== current.record_sessions) {
        // Whether sessions are recorded is the admins' decision, as it is for the host group.
        authorize(sshHostGroupPolicy, actor, 'manage', undefined)
        assertStepUp(actor)
        set.record_sessions = input.record_sessions
      }
      if (input.host_group_id !== undefined && input.host_group_id !== current.host_group_id) set.host_group_id = group.id
      if (input.hostnames !== undefined || set.host_group_id) {
        const hostnames = checkHostnames(input.hostnames ?? current.hostnames, group.host_patterns)
        if (!sameList(hostnames, current.hostnames)) await assertHostnamesFree(tx, hostnames, current.id)
        set.hostnames = hostnames
      }
      if (input.public_keys !== undefined) set.public_keys = (await checkHostKeys(input.public_keys)).map(plainKeyLine)
      if (!Object.keys(set).length) return current
      const [row] = await tx.update(schema.sshHosts).set(set).where(eq(schema.sshHosts.id, id)).returning()
      await recordEvent(ctx, eventFor(actor, 'ssh_hosts.update', hostSubject(id), { fields: Object.keys(set), ...(set.record_sessions !== undefined && { record_sessions: set.record_sessions }) }), tx)
      return row!
    })
  } catch (error) {
    return nameTaken(error)
  }
}

/** Remove a host. Nobody reaches it through the gateway any more. */
export async function deleteSshHost(ctx: Context, actor: Actor, id: string): Promise<void> {
  authorize(sshHostPolicy, actor, 'manage', undefined)
  await withTransaction(ctx, async (tx) => {
    const [host] = await tx.select().from(schema.sshHosts).where(eq(schema.sshHosts.id, id)).for('update')
    if (!host) throw new NotFoundError('Host not found')
    await tx.delete(schema.sshHosts).where(eq(schema.sshHosts.id, id))
    await recordEvent(ctx, eventFor(actor, 'ssh_hosts.delete', hostSubject(id), { name: host.name }), tx)
  })
}

export type SshHostListRow = SshHostRow & { host_group: { id: string; slug: string; name: string } }

export async function listSshHosts(ctx: Context, actor: Actor, input: CursorInput & { host_group_id?: string; query?: string }) {
  authorize(sshHostPolicy, actor, 'read', undefined)
  const h = schema.sshHosts
  const page = keyset(byName(h.name, h.id), input)
  const pattern = input.query?.trim() ? `%${input.query.trim().replace(/[\\%_]/g, '\\$&')}%` : null
  const rows = await ctx.db
    .select({ cursor_keys: page.keys, host: h, host_group: { id: schema.sshHostGroups.id, slug: schema.sshHostGroups.slug, name: schema.sshHostGroups.name } })
    .from(h)
    .innerJoin(schema.sshHostGroups, eq(schema.sshHostGroups.id, h.host_group_id))
    .where(and(input.host_group_id ? eq(h.host_group_id, input.host_group_id) : undefined, pattern ? or(ilike(h.name, pattern), sql`array_to_string(${h.hostnames}, ' ') ilike ${pattern}`) : undefined, page.where))
    .orderBy(...page.orderBy)
    .limit(page.limit)
  const result = paged(rows, input.limit)
  return { rows: result.rows.map((r): SshHostListRow => ({ ...r.host, host_group: r.host_group })), next_cursor: result.next_cursor }
}

export async function getSshHost(ctx: Context, actor: Actor, id: string): Promise<SshHostListRow> {
  authorize(sshHostPolicy, actor, 'read', undefined)
  const [row] = await ctx.db
    .select({ host: schema.sshHosts, host_group: { id: schema.sshHostGroups.id, slug: schema.sshHostGroups.slug, name: schema.sshHostGroups.name } })
    .from(schema.sshHosts)
    .innerJoin(schema.sshHostGroups, eq(schema.sshHostGroups.id, schema.sshHosts.host_group_id))
    .where(eq(schema.sshHosts.id, id))
  if (!row) throw new NotFoundError('Host not found')
  return { ...row.host, host_group: row.host_group }
}

