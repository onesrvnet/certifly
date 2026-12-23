import { type Executor, schema } from '@certifly/db'
import type { SshPublicKey } from '@certifly/pki'
import { and, desc, eq, isNull, sql } from 'drizzle-orm'
import { eventFor, recordEvent, withTransaction } from './audit'
import { assertStepUp } from './auth/sessions'
import type { Context } from './context'
import { ConflictError, NotFoundError, ValidationError } from './errors'
import { type Actor, authorize, sshUserKeyPolicy } from './policies'
import { parseSubmittedKey, plainKeyLine } from './ssh-keys'
import { stripControlCharacters } from './text'

export type SshUserKeyRow = typeof schema.sshUserKeys.$inferSelect
type UserRow = typeof schema.users.$inferSelect

const subjectOf = (id: string) => ({ type: 'ssh_user_key', id })

/**
 * Register an ordinary SSH key for signing in to gateways. Only for oneself and with a fresh
 * confirmation: whoever holds the key counts as this person from then on.
 */
export async function createSshUserKey(ctx: Context, actor: Actor, input: { name: string; public_key: string }): Promise<SshUserKeyRow> {
  authorize(sshUserKeyPolicy, actor, 'create', { user_id: actor.id })
  assertStepUp(actor)
  const name = stripControlCharacters(String(input.name ?? '')).trim()
  if (!name || name.length > 100) throw new ValidationError('The name must be 1 to 100 characters')
  const key = await parseSubmittedKey(input.public_key, { allowSk: true })
  if (key.sk) throw new ValidationError('Register security keys with the certifly CLI', 'ssh_key_type')
  return withTransaction(ctx, async (tx) => {
    const [row] = await tx
      .insert(schema.sshUserKeys)
      .values({ user_id: actor.id, name, public_key: plainKeyLine(key), fingerprint: key.fingerprint })
      .onConflictDoNothing({ target: schema.sshUserKeys.fingerprint })
      .returning()
    if (!row) throw new ConflictError('This key is already registered. If it was revoked, restore it instead.', 'ssh_key_already_registered')
    await recordEvent(ctx, eventFor(actor, 'ssh_user_keys.create', subjectOf(row.id), { fingerprint: key.fingerprint }), tx)
    return row
  })
}

/** A person's keys: active ones first, newest first within each. Admins may list anyone's. */
export async function listSshUserKeys(ctx: Context, actor: Actor, input: { user_id?: string } = {}): Promise<SshUserKeyRow[]> {
  const user_id = input.user_id ?? actor.id
  if (user_id !== actor.id && !sshUserKeyPolicy.can(actor, 'read', { user_id })) throw new NotFoundError('User not found')
  authorize(sshUserKeyPolicy, actor, 'read', { user_id })
  const k = schema.sshUserKeys
  return ctx.db.select().from(k).where(eq(k.user_id, user_id)).orderBy(sql`${k.revoked_at} is not null`, desc(k.created_at), desc(k.id))
}

/** Revoke a key. Gateways refuse it from now on and end the sessions that were opened with it. */
export async function revokeSshUserKey(ctx: Context, actor: Actor, id: string): Promise<SshUserKeyRow> {
  const k = schema.sshUserKeys
  const [key] = await ctx.db.select().from(k).where(eq(k.id, id))
  if (!key || !sshUserKeyPolicy.can(actor, 'read', key)) throw new NotFoundError('Key not found')
  authorize(sshUserKeyPolicy, actor, 'revoke', key)
  assertStepUp(actor)
  return withTransaction(ctx, async (tx) => {
    const [row] = await tx.update(k).set({ revoked_at: new Date(), revoked_by_user_id: actor.id }).where(and(eq(k.id, id), isNull(k.revoked_at))).returning()
    if (!row) return { ...key, revoked_at: key.revoked_at ?? new Date() }
    await recordEvent(ctx, eventFor(actor, 'ssh_user_keys.revoke', subjectOf(id), { user_id: key.user_id, fingerprint: key.fingerprint }), tx)
    return row
  })
}

/** Accept a revoked key again. Sessions its revocation ended stay ended. */
export async function restoreSshUserKey(ctx: Context, actor: Actor, id: string): Promise<SshUserKeyRow> {
  const k = schema.sshUserKeys
  return withTransaction(ctx, async (tx) => {
    const [key] = await tx.select().from(k).where(eq(k.id, id)).for('update')
    if (!key || !sshUserKeyPolicy.can(actor, 'read', key)) throw new NotFoundError('Key not found')
    if (!key.revoked_at) return key
    authorize(sshUserKeyPolicy, actor, 'restore', key)
    assertStepUp(actor)
    const [row] = await tx.update(k).set({ revoked_at: null, revoked_by_user_id: null }).where(eq(k.id, id)).returning()
    await recordEvent(ctx, eventFor(actor, 'ssh_user_keys.restore', subjectOf(id), { user_id: key.user_id, fingerprint: key.fingerprint }), tx)
    return row!
  })
}

export interface SshKeyOwner {
  user: UserRow
  /** A registered security key; false for an ordinary key. */
  security_key: boolean
  attested: boolean
}

/** The active person a registered, unrevoked key belongs to, or null. */
export async function findSshKeyOwner(db: Executor, key: SshPublicKey): Promise<SshKeyOwner | null> {
  const u = schema.users
  if (key.sk) {
    const k = schema.sshSecurityKeys
    const [row] = await db.select({ user: u, attested: k.attested }).from(k).innerJoin(u, eq(u.id, k.user_id)).where(and(eq(k.fingerprint, key.fingerprint), isNull(k.revoked_at), isNull(u.deleted_at)))
    return row ? { user: row.user, security_key: true, attested: row.attested } : null
  }
  const k = schema.sshUserKeys
  const [row] = await db.select({ user: u }).from(k).innerJoin(u, eq(u.id, k.user_id)).where(and(eq(k.fingerprint, key.fingerprint), isNull(k.revoked_at), isNull(u.deleted_at)))
  return row ? { user: row.user, security_key: false, attested: false } : null
}

/** Remember when a key was last used to reach a host. */
export async function touchSshKey(db: Executor, key: SshPublicKey): Promise<void> {
  const table = key.sk ? schema.sshSecurityKeys : schema.sshUserKeys
  await db.update(table).set({ last_used_at: new Date() }).where(eq(table.fingerprint, key.fingerprint))
}
