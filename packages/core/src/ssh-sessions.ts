import { type Executor, schema, type Transaction } from '@certifly/db'
import { buildSshCertificate, canonicalIp, generateSshSerial, ipInCidr, parseAuthorizedKey, parseIp, type SshPublicKey } from '@certifly/pki'
import { and, asc, count, desc, eq, gt, inArray, isNotNull, isNull, lt, notInArray, or } from 'drizzle-orm'
import { eventFor, recordEvent, systemEvent, withTransaction } from './audit'
import { assertStepUp } from './auth/sessions'
import { userCode } from './cli-auth'
import type { Context } from './context'
import { type CursorInput, keyset, paged } from './cursor'
import { AuthorizationError, ConflictError, NotFoundError, RateLimitError, ValidationError } from './errors'
import { type Actor, authorize, sshHostPolicy, sshSessionPolicy } from './policies'
import { type HostGroupAccess, loginsOnHost, resolveSshAccess } from './ssh-access'
import { currentSshCa, sshCaSigner } from './ssh-cas'
import { SSH_SESSION_EXTENSIONS } from './ssh-host-groups'
import { parseSubmittedKey, plainKeyLine } from './ssh-keys'
import { gatewayEvent, type SshGatewayRow } from './ssh-gateways'
import { findSshKeyOwner, type SshKeyOwner, touchSshKey } from './ssh-user-keys'
import { stripControlCharacters } from './text'

export type SshSessionRow = typeof schema.sshSessions.$inferSelect
export type SshSessionStatus = SshSessionRow['status']
type HostRow = typeof schema.sshHosts.$inferSelect

/** How long a person has to approve a session, and then the gateway to connect. */
export const SSH_SESSION_APPROVAL_MS = 5 * 60 * 1000
export const SSH_SESSION_CERTIFICATE_SECONDS = 120
/** How long after the first try a session may try again to reach its host, on the same approval. */
const SSH_SESSION_CONNECT_MS = 15 * 60 * 1000
export const SSH_SESSION_POLL_SECONDS = 2
export const SSH_SESSION_SYNC_SECONDS = 5
const MAX_OPEN_REQUESTS = 10
const MAX_LISTED_HOSTS = 2000
/** A session the gateway does not name in a sync is over; a new one may not be in its list yet. */
const LOST_AFTER_MS = 30 * 1000
/** Without a sync for this long the gateway is gone, and its sessions with it. */
const GATEWAY_SILENT_MS = 5 * 60 * 1000
/** The certificate counts from this far in the past, so small clock differences do not matter. */
const BACKDATE_MS = 2 * 60 * 1000

/** Why a gateway ended a session. */
export const GATEWAY_END_REASONS = ['closed', 'host_unreachable', 'host_key_changed', 'host_login_failed', 'recording_failed', 'gateway_stopped'] as const
export type GatewayEndReason = (typeof GATEWAY_END_REASONS)[number]

const subjectOf = (id: string) => ({ type: 'ssh_session', id })
const notFound = () => new NotFoundError('Session not found')
const expired = () => new NotFoundError('This request has expired or does not exist', 'ssh_session_expired')

// ---------------------------------------------------------------------------------------------
// Who may reach what

/** Whether the key fits the host group's key policy. */
function keyAllowed(policy: HostGroupAccess['host_group']['key_policy'], owner: SshKeyOwner): boolean {
  return policy === 'any' || (owner.security_key && (policy === 'sk' || owner.attested))
}

/** The rules besides the login: the key, the person's address and the gateway of the host group. */
function groupRefusal(group: HostGroupAccess['host_group'], gateway: SshGatewayRow, owner: SshKeyOwner, source_ip: string): AuthorizationError | null {
  if (group.gateway_id !== gateway.id) return new AuthorizationError('This host is not behind this gateway', 'ssh_no_access')
  if (!keyAllowed(group.key_policy, owner)) {
    return new AuthorizationError(group.key_policy === 'sk' ? 'This host needs a registered security key' : 'This host needs a YubiKey registered with a genuine Yubico attestation', 'ssh_key_policy')
  }
  if (group.source_address.length && !group.source_address.some((range) => canonicalIp(range) === source_ip || ipInCidr(source_ip, range))) {
    return new AuthorizationError('This host cannot be reached from your address', 'ssh_source_address')
  }
  return null
}

/**
 * Find the host by its name, one of its host names, or the first part of one when only one host
 * the person can reach has it. Hosts they cannot reach look like hosts that do not exist.
 */
async function findHost(db: Executor, access: HostGroupAccess[], gateway: SshGatewayRow, wanted: string): Promise<{ host: HostRow; entry: HostGroupAccess }> {
  const missing = () => new NotFoundError('There is no host with this name that you can reach', 'ssh_host_not_found')
  const entries = access.filter((a) => a.host_group.gateway_id === gateway.id)
  const name = wanted.trim().toLowerCase()
  if (!name || !entries.length) throw missing()
  const hosts = await db.select().from(schema.sshHosts).where(inArray(schema.sshHosts.host_group_id, entries.map((e) => e.host_group.id)))
  let found = hosts.filter((h) => h.name.toLowerCase() === name)
  if (!found.length) found = hosts.filter((h) => h.hostnames.includes(name))
  if (!found.length) found = hosts.filter((h) => [h.name.toLowerCase(), ...h.hostnames].some((n) => parseIp(n) === null && n.split('.')[0] === name))
  if (found.length > 1) throw new ConflictError(`Several hosts match: ${found.slice(0, 5).map((h) => h.name).join(', ')}. Use the full name.`, 'ssh_host_ambiguous')
  const host = found[0]
  if (!host) throw missing()
  return { host, entry: entries.find((e) => e.host_group.id === host.host_group_id)! }
}

/** The login the person named, or their only sensible one: their own username, else the single login they have. */
function chooseLogin(logins: string[], username: string, wanted: string | undefined): string {
  if (wanted) {
    if (!logins.includes(wanted)) throw new AuthorizationError('You cannot log in to this host with this name', 'ssh_login_not_allowed')
    return wanted
  }
  if (logins.includes(username)) return username
  if (logins.length === 1) return logins[0]!
  throw new ValidationError(`Choose a login: ${logins.join(', ')}`, 'ssh_login_required', { logins: logins })
}

/** An address as text that compares equal for the same address; IPv4 inside IPv6 becomes IPv4. */
function sourceIp(value: string): string {
  const ip = canonicalIp(String(value ?? '').trim().replace(/^::ffff:(?=\d+\.\d+\.\d+\.\d+$)/i, ''))
  if (!ip) throw new ValidationError('source_ip is not an IP address')
  return ip
}

// ---------------------------------------------------------------------------------------------
// Asked by the gateway

/** Whose key this is. The gateway calls it once the client has proven it holds the key. */
export async function identifySshKey(ctx: Context, public_key: string): Promise<SshKeyOwner | null> {
  return findSshKeyOwner(ctx.db, await parseSubmittedKey(public_key, { allowSk: true }))
}

/** The hosts the owner of a key can reach through this gateway, with their logins, their own username first. */
export async function listGatewayHosts(ctx: Context, gateway: SshGatewayRow, input: { public_key: string; source_ip: string }) {
  const owner = await findSshKeyOwner(ctx.db, await parseSubmittedKey(input.public_key, { allowSk: true }))
  if (!owner) throw new AuthorizationError('This key is not registered', 'ssh_key_not_registered')
  const source_ip = sourceIp(input.source_ip)
  const { username, access } = await resolveSshAccess(ctx.db, owner.user)
  const entries = access.filter((a) => !groupRefusal(a.host_group, gateway, owner, source_ip))
  if (!entries.length) return []
  const h = schema.sshHosts
  const hosts = await ctx.db.select().from(h).where(inArray(h.host_group_id, entries.map((e) => e.host_group.id))).orderBy(asc(h.name), asc(h.id)).limit(MAX_LISTED_HOSTS)
  return hosts.map((host) => {
    const entry = entries.find((e) => e.host_group.id === host.host_group_id)!
    const { host_group } = entry
    const logins = loginsOnHost(entry, username, host)
    return { host, host_group, logins: logins.includes(username) ? [username, ...logins.filter((l) => l !== username)] : logins }
  })
}

export interface StartSshSessionInput {
  public_key: string
  /** A host name; see `findHost`. */
  host: string
  login?: string
  source_ip: string
  client_version?: string
}

/** An earlier approval that still covers this person, key, address and host group. */
async function rememberedApproval(db: Executor, owner: SshKeyOwner, group: HostGroupAccess['host_group'], fingerprint: string, source_ip: string, now: Date) {
  if (group.approval_ttl_seconds <= 0) return null
  const s = schema.sshSessions
  const [last] = await db
    .select()
    .from(s)
    .where(
      and(
        eq(s.user_id, owner.user.id),
        eq(s.fingerprint, fingerprint),
        eq(s.source_ip, source_ip),
        eq(s.host_group_id, group.id),
        isNull(s.approved_by_session_id),
        gt(s.approved_at, new Date(now.getTime() - group.approval_ttl_seconds * 1000)),
      ),
    )
    .orderBy(desc(s.approved_at))
    .limit(1)
  if (!last) return null
  // Ending or denying a session by hand says something was wrong, so ask again from then on.
  const [stopped] = await db
    .select({ id: s.id })
    .from(s)
    .where(and(eq(s.user_id, owner.user.id), or(gt(s.end_requested_at, last.approved_at!), and(eq(s.status, 'denied'), gt(s.ended_at, last.approved_at!)))))
    .limit(1)
  return stopped ? null : last
}

/**
 * A person asked the gateway for a host. Checks everything that can be refused right away, then
 * waits for their approval in the browser, unless an earlier one still counts.
 */
export async function startSshSession(ctx: Context, gateway: SshGatewayRow, input: StartSshSessionInput): Promise<SshSessionRow> {
  const key = await parseSubmittedKey(input.public_key, { allowSk: true })
  const source_ip = sourceIp(input.source_ip)
  const client_version = stripControlCharacters(String(input.client_version ?? '')).trim().slice(0, 255) || null
  return withTransaction(ctx, async (tx) => {
    const owner = await findSshKeyOwner(tx, key)
    if (!owner) throw new AuthorizationError('This key is not registered', 'ssh_key_not_registered')
    // One request of a person at a time, so the limit below holds.
    await tx.select({ id: schema.users.id }).from(schema.users).where(eq(schema.users.id, owner.user.id)).for('no key update')
    const { username, access } = await resolveSshAccess(tx, owner.user)
    const { host, entry } = await findHost(tx, access, gateway, String(input.host ?? ''))
    const refusal = groupRefusal(entry.host_group, gateway, owner, source_ip)
    if (refusal) throw refusal
    const login = chooseLogin(loginsOnHost(entry, username, host), username, input.login)

    const now = new Date()
    const s = schema.sshSessions
    const remembered = await rememberedApproval(tx, owner, entry.host_group, key.fingerprint, source_ip, now)
    if (!remembered) {
      const [open] = await tx.select({ n: count() }).from(s).where(and(eq(s.user_id, owner.user.id), eq(s.status, 'pending'), gt(s.expires_at, now)))
      if ((open?.n ?? 0) >= MAX_OPEN_REQUESTS) throw new RateLimitError('Too many sessions are waiting for your approval')
    }
    const [row] = await tx
      .insert(s)
      .values({
        gateway_id: gateway.id,
        gateway_name: gateway.name,
        user_id: owner.user.id,
        host_id: host.id,
        host_name: host.name,
        host_group_id: entry.host_group.id,
        login,
        public_key: plainKeyLine(key),
        fingerprint: key.fingerprint,
        source_ip,
        client_version,
        status: remembered ? 'approved' : 'pending',
        user_code: userCode(),
        expires_at: new Date(now.getTime() + SSH_SESSION_APPROVAL_MS),
        approved_at: remembered ? now : null,
        approved_by_session_id: remembered?.id ?? null,
      })
      .returning()
    return row!
  })
}

export const sshSessionApprovalUrl = (ctx: Context, id: string) => `${ctx.base_url.replace(/\/$/, '')}/ssh/sessions/${id}/approve`

/** The gateway asks whether the person has decided. Throws once they never can. */
export async function pollSshSession(ctx: Context, gateway: SshGatewayRow, id: string): Promise<'pending' | 'approved'> {
  const [row] = await ctx.db.select().from(schema.sshSessions).where(and(eq(schema.sshSessions.id, id), eq(schema.sshSessions.gateway_id, gateway.id)))
  if (!row) throw notFound()
  if (row.status === 'denied') throw new AuthorizationError('The session was denied', 'ssh_session_denied')
  if ((row.status !== 'pending' && row.status !== 'approved') || row.expires_at <= new Date()) throw expired()
  return row.status
}

export interface SshSessionTarget {
  session: SshSessionRow
  certificate: string
  address: string
  port: number
  host_public_keys: string[]
  port_forwarding: boolean
  /** Whether the person may accept a new host key when the host shows one. */
  can_accept_host_key: boolean
}

/** The person approved the session in their browser, so they act as they would there. */
const personActor = (owner: SshKeyOwner, ip: string): Actor => ({ id: owner.user.id, role: owner.user.role, kind: 'session', ip, reauth_at: null })

/** The host and rules of a session, checked anew, because access may have been taken away since it was asked for. */
async function sessionAccess(tx: Transaction, gateway: SshGatewayRow, session: SshSessionRow) {
  const person_key = await parseAuthorizedKey(session.public_key)
  const owner = await findSshKeyOwner(tx, person_key)
  const [host] = session.host_id ? await tx.select().from(schema.sshHosts).where(eq(schema.sshHosts.id, session.host_id)).for('update') : []
  const { username, access } = owner && owner.user.id === session.user_id ? await resolveSshAccess(tx, owner.user) : { username: '', access: [] }
  const entry = host && access.find((a) => a.host_group.id === host.host_group_id)
  if (!owner || !host || !entry || !loginsOnHost(entry, username, host).includes(session.login)) throw new AuthorizationError('You no longer have access to this host', 'ssh_no_access')
  const group = entry.host_group
  // An approval was given for a host in this host group, with its rules.
  if (group.id !== session.host_group_id) throw new AuthorizationError('The host was moved. Connect again.', 'ssh_no_access')
  const refusal = groupRefusal(group, gateway, owner, session.source_ip)
  if (refusal) throw refusal
  return { person_key, owner, host, group }
}

/**
 * Sign the gateway's key for a session and say where to connect. The certificate only fits this
 * login, works for two minutes and only from the gateway's addresses. Its key ID names the
 * person and the session, which is what the host writes into its own log.
 */
async function openSession(ctx: Context, tx: Transaction, gateway: SshGatewayRow, session: SshSessionRow, access: Awaited<ReturnType<typeof sessionAccess>>, session_key: SshPublicKey): Promise<SshSessionTarget> {
  const { owner, host, group } = access
  const now = Date.now()
  const { ca, key: ca_key } = await currentSshCa(tx)
  const serial = generateSshSerial()
  const certificate = await buildSshCertificate({
    type: 'user',
    public_key: session_key,
    ca_key: await parseAuthorizedKey(ca.public_key),
    signer: sshCaSigner(ctx, ca_key),
    serial,
    key_id: `certifly:${owner.user.email}:${session.id}`,
    principals: [session.login],
    valid_after: new Date(now - BACKDATE_MS),
    valid_before: new Date(now + SSH_SESSION_CERTIFICATE_SECONDS * 1000),
    force_command: group.force_command,
    source_address: gateway.source_addresses,
    extensions: group.user_extensions.filter((e) => (SSH_SESSION_EXTENSIONS as readonly string[]).includes(e)),
  })
  const recorded = host.record_sessions ?? group.record_sessions
  const s = schema.sshSessions
  const [row] = await tx
    .update(s)
    .set({ status: 'active', started_at: session.started_at ?? new Date(now), recorded, certificate_serial: serial.toString() })
    .where(eq(s.id, session.id))
    .returning()
  await touchSshKey(tx, access.person_key)
  await recordEvent(
    ctx,
    gatewayEvent(
      gateway,
      'ssh_sessions.connect',
      subjectOf(session.id),
      {
        user_id: owner.user.id,
        host_id: host.id,
        login: session.login,
        fingerprint: session.fingerprint,
        serial: serial.toString(),
        recorded,
        ...(session.started_at && { retry: true }),
        ...(session.approved_by_session_id && { approved_by_session_id: session.approved_by_session_id }),
      },
      session.source_ip,
    ),
    tx,
  )
  return {
    session: row!,
    certificate: certificate.line,
    address: host.address ?? host.hostnames[0]!,
    port: host.port,
    host_public_keys: host.public_keys,
    port_forwarding: group.user_extensions.includes('permit-port-forwarding'),
    can_accept_host_key: sshHostPolicy.can(personActor(owner, session.source_ip), 'manage', undefined),
  }
}

/** Whether the gateway may still be trying to reach the host: it has not said that it got through, and nobody ended the session. */
const stillConnecting = (session: SshSessionRow) =>
  session.status === 'active' && !session.end_requested_at && !session.host_key_exchange && session.started_at !== null && session.started_at.getTime() > Date.now() - SSH_SESSION_CONNECT_MS

/**
 * Get an approved session its certificate. That works once, except when the gateway could not
 * reach the host and the person tries again (`retry`), which needs no new approval. Access is
 * checked again here, because it may have been taken away while the person was approving.
 */
export async function signSshSession(ctx: Context, gateway: SshGatewayRow, input: { session_id: string; public_key: string; retry?: boolean }): Promise<SshSessionTarget> {
  const session_key = await parseSubmittedKey(input.public_key)
  return withTransaction(ctx, async (tx) => {
    const s = schema.sshSessions
    const [session] = await tx.select().from(s).where(and(eq(s.id, input.session_id), eq(s.gateway_id, gateway.id))).for('update')
    if (!session) throw notFound()
    if (!(input.retry && stillConnecting(session))) {
      if (session.status !== 'approved') throw new ConflictError('The session is not waiting to connect', 'ssh_session_not_approved')
      if (session.expires_at <= new Date()) throw expired()
    }
    return openSession(ctx, tx, gateway, session, await sessionAccess(tx, gateway, session), session_key)
  })
}

/**
 * The host showed a key certifly does not know, and the person accepted it in their terminal.
 * It replaces all keys of the host, so a key from before a reinstallation stops working. Only
 * people who may change hosts can do this, and only while their session has not reached the host.
 * Answers with a new certificate, because the first one may have run out while they decided.
 */
export async function acceptSshHostKey(ctx: Context, gateway: SshGatewayRow, input: { session_id: string; host_public_key: string; public_key: string }): Promise<SshSessionTarget> {
  const session_key = await parseSubmittedKey(input.public_key)
  const host_key = await parseSubmittedKey(input.host_public_key)
  return withTransaction(ctx, async (tx) => {
    const s = schema.sshSessions
    const [session] = await tx.select().from(s).where(and(eq(s.id, input.session_id), eq(s.gateway_id, gateway.id))).for('update')
    if (!session) throw notFound()
    if (!stillConnecting(session)) throw new ConflictError('The session is not waiting for a host key', 'ssh_session_not_waiting')
    const access = await sessionAccess(tx, gateway, session)
    const { owner, host } = access
    authorize(sshHostPolicy, personActor(owner, session.source_ip), 'manage', undefined)

    const line = plainKeyLine(host_key)
    // Someone else may have accepted the same key in the meantime.
    if (!host.public_keys.includes(line)) {
      const replaced = await Promise.all(host.public_keys.map(async (k) => (await parseAuthorizedKey(k)).fingerprint))
      const [updated] = await tx.update(schema.sshHosts).set({ public_keys: [line] }).where(eq(schema.sshHosts.id, host.id)).returning()
      access.host = updated!
      await recordEvent(
        ctx,
        gatewayEvent(gateway, 'ssh_hosts.update', { type: 'ssh_host', id: host.id }, { fields: ['public_keys'], user_id: owner.user.id, session_id: session.id, fingerprint: host_key.fingerprint, replaced }, session.source_ip),
        tx,
      )
    }
    return openSession(ctx, tx, gateway, session, access, session_key)
  })
}

/** Key exchanges that a quantum computer cannot undo, so a recorded connection stays secret. */
const QUANTUM_SAFE_KEY_EXCHANGES = new Set([
  'mlkem768x25519-sha256',
  'mlkem768nistp256-sha256',
  'mlkem1024nistp384-sha384',
  'sntrup761x25519-sha512',
  'sntrup761x25519-sha512@openssh.com',
])
export const isQuantumSafeKeyExchange = (name: string) => QUANTUM_SAFE_KEY_EXCHANGES.has(name)

/**
 * The gateway says how both connections of a session agreed on their keys, once it is through to
 * the host. Repeating the call changes nothing. The audit log has the connection itself already.
 */
export async function updateGatewaySession(ctx: Context, gateway: SshGatewayRow, input: { session_id: string; client_key_exchange: string; host_key_exchange: string }): Promise<void> {
  const { session_id, client_key_exchange, host_key_exchange } = input
  const s = schema.sshSessions
  const rows = await ctx.db
    .update(s)
    .set({ client_key_exchange, host_key_exchange })
    .where(and(eq(s.id, session_id), eq(s.gateway_id, gateway.id), isNotNull(s.started_at)))
    .returning({ id: s.id })
  if (!rows.length) throw notFound()
}

/** The gateway closed a session, or could not open it. Repeating the call changes nothing. */
export async function endGatewaySession(ctx: Context, gateway: SshGatewayRow, input: { session_id: string; reason: GatewayEndReason }): Promise<void> {
  await withTransaction(ctx, async (tx) => {
    const s = schema.sshSessions
    const [session] = await tx.select().from(s).where(and(eq(s.id, input.session_id), eq(s.gateway_id, gateway.id))).for('update')
    if (!session) throw notFound()
    if (session.status === 'ended' || session.status === 'denied') return
    // When certifly asked for the end, that is the reason, whatever the gateway saw.
    const end_reason = session.end_reason ?? input.reason
    await tx.update(s).set({ status: 'ended', ended_at: new Date(), end_reason }).where(eq(s.id, session.id))
    if (session.started_at) await recordEvent(ctx, gatewayEvent(gateway, 'ssh_sessions.end', subjectOf(session.id), { user_id: session.user_id, host_id: session.host_id, reason: end_reason }, session.source_ip), tx)
  })
}

/**
 * The gateway reports its open sessions every few seconds and learns which ones to close:
 * those someone ended, and those the person may no longer have because their account, key,
 * group, rule or host changed. Sessions it no longer names are over.
 */
export async function syncSshGateway(ctx: Context, gateway: SshGatewayRow, input: { session_ids: string[]; version?: string }): Promise<{ end: { session_id: string; reason: string }[] }> {
  const s = schema.sshSessions
  const now = new Date()
  const version = stripControlCharacters(String(input.version ?? '')).trim().slice(0, 50)
  await ctx.db.update(schema.sshGateways).set({ last_seen_at: now, ...(version && { version }) }).where(eq(schema.sshGateways.id, gateway.id))

  const lost = await ctx.db
    .select({ id: s.id })
    .from(s)
    .where(and(eq(s.gateway_id, gateway.id), eq(s.status, 'active'), lt(s.started_at, new Date(now.getTime() - LOST_AFTER_MS)), input.session_ids.length ? notInArray(s.id, input.session_ids) : undefined))
  await endLostSessions(ctx, lost.map((r) => r.id), now)
  if (!input.session_ids.length) return { end: [] }

  const rows = await ctx.db.select().from(s).where(and(eq(s.gateway_id, gateway.id), eq(s.status, 'active'), inArray(s.id, input.session_ids)))
  const hosts = new Map((await ctx.db.select().from(schema.sshHosts).where(inArray(schema.sshHosts.id, rows.flatMap((r) => r.host_id ?? [])))).map((h) => [h.id, h]))
  const owners = new Map<string, SshKeyOwner | null>()
  const accesses = new Map<string, { username: string; access: HostGroupAccess[] }>()
  const end = input.session_ids.filter((id) => !rows.some((r) => r.id === id)).map((session_id) => ({ session_id, reason: 'unknown' }))
  for (const row of rows) {
    if (row.end_requested_at) {
      end.push({ session_id: row.id, reason: row.end_reason ?? 'ended_by_admin' })
      continue
    }
    if (!owners.has(row.fingerprint)) owners.set(row.fingerprint, await findSshKeyOwner(ctx.db, await parseAuthorizedKey(row.public_key)))
    const owner = owners.get(row.fingerprint)
    if (owner && !accesses.has(owner.user.id)) accesses.set(owner.user.id, await resolveSshAccess(ctx.db, owner.user))
    const host = row.host_id ? hosts.get(row.host_id) : undefined
    const granted = owner && owner.user.id === row.user_id ? accesses.get(owner.user.id) : undefined
    const entry = host && granted?.access.find((a) => a.host_group.id === host.host_group_id)
    if (owner && host && granted && entry && loginsOnHost(entry, granted.username, host).includes(row.login) && !groupRefusal(entry.host_group, gateway, owner, row.source_ip)) continue
    await ctx.db.update(s).set({ end_reason: 'access_removed' }).where(and(eq(s.id, row.id), eq(s.status, 'active'), isNull(s.end_reason)))
    end.push({ session_id: row.id, reason: 'access_removed' })
  }
  return { end }
}

/** Mark sessions nobody is holding open any more as ended. */
async function endLostSessions(ctx: Context, ids: string[], now: Date): Promise<number> {
  if (!ids.length) return 0
  const s = schema.sshSessions
  return withTransaction(ctx, async (tx) => {
    const rows = await tx.update(s).set({ status: 'ended', ended_at: now, end_reason: 'lost' }).where(and(inArray(s.id, ids), eq(s.status, 'active'))).returning()
    for (const row of rows) await recordEvent(ctx, systemEvent('ssh_sessions.end', subjectOf(row.id), { user_id: row.user_id, host_id: row.host_id, reason: 'lost' }), tx)
    return rows.length
  })
}

/** Close the books on sessions of gateways that went silent, and drop old requests that never connected. */
export async function cleanupSshSessions(ctx: Context, requests_before: Date, now = new Date()) {
  const s = schema.sshSessions
  const g = schema.sshGateways
  const silent = await ctx.db
    .select({ id: s.id })
    .from(s)
    .innerJoin(g, eq(g.id, s.gateway_id))
    .where(and(eq(s.status, 'active'), lt(g.last_seen_at, new Date(now.getTime() - GATEWAY_SILENT_MS))))
  const lost = await endLostSessions(ctx, silent.map((r) => r.id), now)
  const requests = await ctx.db.delete(s).where(and(isNull(s.started_at), lt(s.expires_at, requests_before))).returning({ id: s.id })
  return { lost, requests: requests.length }
}

// ---------------------------------------------------------------------------------------------
// In the browser

/** The person's own request, for the approval page. */
async function ownRequest(db: Executor, actor: Actor, id: string, lock = false): Promise<SshSessionRow> {
  if (actor.kind !== 'session') throw new AuthorizationError('Use a signed-in session for this')
  const s = schema.sshSessions
  const query = db.select().from(s).where(and(eq(s.id, id), eq(s.user_id, actor.id)))
  const [row] = lock ? await query.for('update') : await query
  // One that ended without an approval was withdrawn: the person closed ssh while it waited.
  if (!row || row.expires_at <= new Date() || (row.status === 'ended' && !row.approved_at)) throw expired()
  return row
}

export const getSshSessionRequest = (ctx: Context, actor: Actor, id: string) => ownRequest(ctx.db, actor, id)

/**
 * Approve or deny one's own waiting session. Approving is the second factor next to the SSH
 * key, so it needs a fresh confirmation; denying does not.
 */
async function decide(ctx: Context, actor: Actor, id: string, status: 'approved' | 'denied'): Promise<SshSessionRow> {
  return withTransaction(ctx, async (tx) => {
    const row = await ownRequest(tx, actor, id, true)
    if (status === 'approved') assertStepUp(actor)
    if (row.status !== 'pending') return row
    const now = new Date()
    const [updated] = await tx
      .update(schema.sshSessions)
      .set(status === 'approved' ? { status, approved_at: now, expires_at: new Date(now.getTime() + SSH_SESSION_APPROVAL_MS) } : { status, ended_at: now, end_reason: 'denied' })
      .where(eq(schema.sshSessions.id, id))
      .returning()
    await recordEvent(ctx, eventFor(actor, status === 'approved' ? 'ssh_sessions.approve' : 'ssh_sessions.deny', subjectOf(id), { host_id: row.host_id, login: row.login, source_ip: row.source_ip, user_code: row.user_code }), tx)
    return updated!
  })
}

export const approveSshSession = (ctx: Context, actor: Actor, id: string) => decide(ctx, actor, id, 'approved')
export const denySshSession = (ctx: Context, actor: Actor, id: string) => decide(ctx, actor, id, 'denied')

export type SshSessionListRow = SshSessionRow & { user: { id: string; name: string; email: string } | null }

export interface ListSshSessionsInput extends CursorInput {
  user_id?: string
  host_id?: string
  status?: SshSessionStatus
}

/** Sessions, newest first. People see their own, admins everyone's. */
export async function listSshSessions(ctx: Context, actor: Actor, input: ListSshSessionsInput) {
  authorize(sshSessionPolicy, actor, 'read', { user_id: actor.id })
  const s = schema.sshSessions
  const u = schema.users
  const everyone = sshSessionPolicy.can(actor, 'read', { user_id: null })
  const page = keyset(
    [
      { expr: s.created_at, type: 'timestamptz', direction: 'desc' },
      { expr: s.id, type: 'uuid', direction: 'desc' },
    ],
    input,
  )
  const rows = await ctx.db
    .select({ cursor_keys: page.keys, session: s, user: { id: u.id, name: u.name, email: u.email } })
    .from(s)
    .leftJoin(u, eq(u.id, s.user_id))
    .where(
      and(
        everyone ? undefined : eq(s.user_id, actor.id),
        input.user_id ? eq(s.user_id, input.user_id) : undefined,
        input.host_id ? eq(s.host_id, input.host_id) : undefined,
        input.status ? eq(s.status, input.status) : undefined,
        page.where,
      ),
    )
    .orderBy(...page.orderBy)
    .limit(page.limit)
  const result = paged(rows, input.limit)
  return { rows: result.rows.map((r): SshSessionListRow => ({ ...r.session, user: r.user?.id ? r.user : null })), next_cursor: result.next_cursor }
}

async function findReadable(db: Executor, actor: Actor, id: string): Promise<SshSessionListRow> {
  const u = schema.users
  const [row] = await db
    .select({ session: schema.sshSessions, user: { id: u.id, name: u.name, email: u.email } })
    .from(schema.sshSessions)
    .leftJoin(u, eq(u.id, schema.sshSessions.user_id))
    .where(eq(schema.sshSessions.id, id))
  if (!row || !sshSessionPolicy.can(actor, 'read', row.session)) throw notFound()
  return { ...row.session, user: row.user?.id ? row.user : null }
}

export const getSshSession = (ctx: Context, actor: Actor, id: string) => findReadable(ctx.db, actor, id)

/** End a session. A connected one closes when its gateway syncs next, within seconds. */
export async function endSshSession(ctx: Context, actor: Actor, id: string): Promise<SshSessionListRow> {
  const found = await findReadable(ctx.db, actor, id)
  authorize(sshSessionPolicy, actor, 'end', found)
  await withTransaction(ctx, async (tx) => {
    const s = schema.sshSessions
    const [row] = await tx.select().from(s).where(eq(s.id, id)).for('update')
    if (!row || row.status === 'ended' || row.status === 'denied' || row.end_requested_at) return
    const now = new Date()
    const end_reason = row.user_id === actor.id ? 'ended_by_user' : 'ended_by_admin'
    await tx.update(s).set({ end_requested_at: now, end_reason, ...(row.status !== 'active' && { status: 'ended' as const, ended_at: now }) }).where(eq(s.id, id))
    await recordEvent(ctx, eventFor(actor, 'ssh_sessions.request_end', subjectOf(id), { user_id: row.user_id, host_id: row.host_id }), tx)
  })
  return findReadable(ctx.db, actor, id)
}
