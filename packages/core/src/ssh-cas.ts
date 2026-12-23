import { type Executor, schema, type Transaction } from '@certifly/db'
import type { EncryptedKeyRecord, KeyAlgorithm, Signer } from '@certifly/keyvault'
import { formatAuthorizedKey, parsePrivateKeyForImport, PkiError, sshPublicKeyFromSpki } from '@certifly/pki'
import { asc, desc, eq, sql } from 'drizzle-orm'
import { eventFor, recordEvent, withTransaction } from './audit'
import { assertStepUp } from './auth/sessions'
import type { Context } from './context'
import { ConflictError, NotFoundError, ValidationError } from './errors'
import { type Actor, authorize, sshCaPolicy } from './policies'

export type SshCaRow = typeof schema.sshCas.$inferSelect
export type SshCaKeyRow = typeof schema.sshCaKeys.$inferSelect

/** Algorithms certifly generates SSH CA keys with. Imports also accept the other supported sizes. */
export const SSH_CA_ALGORITHMS = ['ed25519', 'ecdsa-p256', 'rsa-4096'] as const satisfies readonly KeyAlgorithm[]
const IMPORT_ALGORITHMS: readonly string[] = ['ed25519', 'ecdsa-p256', 'ecdsa-p384', 'rsa-2048', 'rsa-3072', 'rsa-4096']

export const SSH_SLUG_PATTERN = /^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$/

const subjectOf = (id: string) => ({ type: 'ssh_ca', id })

/** The AAD both envelope layers of an SSH CA key are bound to. */
export const sshCaKeyBinding = (ca_id: string, key_id: string) => `ssh_ca_key:${ca_id}:${key_id}`

export function checkSlug(slug: string): string {
  if (!SSH_SLUG_PATTERN.test(slug)) throw new ValidationError('The slug must be lowercase letters, digits and hyphens (at most 64)', 'invalid_slug')
  return slug
}

export function sshCaKeyRecord(row: SshCaKeyRow): EncryptedKeyRecord {
  return { alg: row.alg, kek_id: row.kek_id, wrapped_dek: row.wrapped_dek, dek_iv: row.dek_iv, dek_tag: row.dek_tag, ciphertext: row.ciphertext, iv: row.iv, tag: row.tag }
}

/**
 * A signer for the CA's key. RSA keys sign with SHA-512 (`rsa-sha2-512`), as OpenSSH expects of
 * new certificates. The key is decrypted only inside the keyvault, for each signature.
 */
export function sshCaSigner(ctx: Context, key: SshCaKeyRow): Signer {
  const algorithm = key.algorithm as KeyAlgorithm
  return ctx.keys.signer(sshCaKeyRecord(key), sshCaKeyBinding(key.ssh_ca_id, key.id), algorithm, algorithm.startsWith('rsa-') ? { hash: 'SHA-512' } : undefined)
}

/** Hosts trust at most two keys at once: the current one and the one replacing it, or the one it replaced. */
const MAX_KEYS = 2

/** `current` signs. `next` was added to take over; `previous` signed before and is only the way back. */
export type SshCaRole = 'current' | 'next' | 'previous'
export type SshCaListRow = SshCaRow & { role: SshCaRole }

/** Every key, the one that signs first. */
async function loadKeys(db: Executor): Promise<SshCaListRow[]> {
  const t = schema.sshCas
  const rows = await db.select().from(t).orderBy(sql`${desc(t.activated_at)} nulls last`, asc(t.created_at), asc(t.id))
  const [current] = rows
  return rows.map((row) => ({ ...row, role: row === current ? 'current' : !row.activated_at && row.created_at > current!.created_at ? 'next' : 'previous' }))
}

/** One change of the keys at a time; released when the transaction ends. */
const lockKeys = (tx: Transaction) => tx.execute(sql`select pg_advisory_xact_lock(hashtext('certifly.ssh_cas'))`)

type Made = { record: Awaited<ReturnType<Context['keys']['generate']>>['record']; algorithm: string; public_key_spki: Uint8Array }

async function store(ctx: Context, tx: Transaction, actor: Actor, source: 'generated' | 'imported', activated_at: Date | null, make: (ca_id: string, key_id: string) => Promise<Made>): Promise<SshCaRow> {
  const ca_id = crypto.randomUUID()
  const key_id = crypto.randomUUID()
  const made = await make(ca_id, key_id)
  const key = await sshPublicKeyFromSpki(made.public_key_spki, 'certifly').catch((error) => {
    if (error instanceof PkiError) throw new ValidationError(error.message, error.code)
    throw error
  })
  const [ca] = await tx
    .insert(schema.sshCas)
    .values({ id: ca_id, key_algorithm: made.algorithm, source, public_key: formatAuthorizedKey(key), fingerprint: key.fingerprint, activated_at })
    .returning()
  await tx.insert(schema.sshCaKeys).values({ id: key_id, ssh_ca_id: ca_id, algorithm: made.algorithm, public_key_spki: new Uint8Array(made.public_key_spki), ...made.record })
  await recordEvent(ctx, eventFor(actor, source === 'generated' ? 'ssh_cas.create' : 'ssh_cas.import', subjectOf(ca_id), { key_algorithm: made.algorithm, fingerprint: key.fingerprint }), tx)
  return ca!
}

const generate = (ctx: Context, algorithm: KeyAlgorithm) => (ca_id: string, key_id: string) => ctx.keys.generate(algorithm, sshCaKeyBinding(ca_id, key_id))

/**
 * Make the first key when there is none, so nobody has to think about it. Called where gateways
 * and host groups are created, whose checks (admin, recent re-authentication) cover it.
 */
export async function ensureSshCa(ctx: Context, tx: Transaction, actor: Actor): Promise<void> {
  await lockKeys(tx)
  const [any] = await tx.select({ id: schema.sshCas.id }).from(schema.sshCas).limit(1)
  if (!any) await store(ctx, tx, actor, 'generated', new Date(), generate(ctx, 'ed25519'))
}

/** The first key signs right away; a later one waits until it is made current. */
async function addKey(ctx: Context, actor: Actor, source: 'generated' | 'imported', make: (ca_id: string, key_id: string) => Promise<Made>): Promise<SshCaListRow> {
  return withTransaction(ctx, async (tx) => {
    await lockKeys(tx)
    const keys = await loadKeys(tx)
    if (keys.length >= MAX_KEYS) throw new ConflictError('Remove the key that is not in use first', 'ssh_ca_limit')
    const row = await store(ctx, tx, actor, source, keys.length ? null : new Date(), make)
    return (await loadKeys(tx)).find((k) => k.id === row.id)!
  })
}

/**
 * Add a new key, made inside the keyvault. It signs nothing until it is made current, so the
 * hosts can learn it first. Admins, interactive session, recent re-authentication.
 */
export async function createSshCa(ctx: Context, actor: Actor, input: { key_algorithm?: (typeof SSH_CA_ALGORITHMS)[number] } = {}): Promise<SshCaListRow> {
  authorize(sshCaPolicy, actor, 'create', undefined)
  assertStepUp(actor)
  const algorithm = input.key_algorithm ?? 'ed25519'
  if (!(SSH_CA_ALGORITHMS as readonly string[]).includes(algorithm)) throw new ValidationError(`The key algorithm must be one of ${SSH_CA_ALGORITHMS.join(', ')}`, 'unsupported_key')
  return addKey(ctx, actor, 'generated', generate(ctx, algorithm))
}

/**
 * Add an existing SSH CA key, for hosts that trust it already. Only unencrypted keys are
 * accepted; an encrypted one is refused with a hint to remove the passphrase first. The key is
 * stored encrypted and cannot be read back. Admins, interactive session, recent re-authentication.
 */
export async function importSshCa(ctx: Context, actor: Actor, input: { private_key: string }): Promise<SshCaListRow> {
  authorize(sshCaPolicy, actor, 'import', undefined)
  assertStepUp(actor)
  return addKey(ctx, actor, 'imported', async (ca_id, key_id) => {
    let parsed: ReturnType<typeof parsePrivateKeyForImport>
    try {
      parsed = parsePrivateKeyForImport(String(input.private_key ?? ''))
    } catch (error) {
      if (error instanceof PkiError) throw new ValidationError(error.message, error.code === 'ssh_key_encrypted' ? 'ssh_key_encrypted' : 'invalid_private_key')
      throw error
    }
    try {
      const imported = await ctx.keys.importPkcs8(parsed.pkcs8, sshCaKeyBinding(ca_id, key_id))
      if (!IMPORT_ALGORITHMS.includes(imported.algorithm)) throw new ValidationError('This key type cannot be an SSH CA', 'unsupported_key')
      return imported
    } catch (error) {
      if (error instanceof ValidationError) throw error
      if (error instanceof Error && error.name === 'KeyvaultError') throw new ValidationError('The private key is not valid', 'invalid_private_key')
      throw error
    } finally {
      parsed.pkcs8.fill(0)
    }
  })
}

/** Every signed-in person may see the public keys. The one that signs comes first. */
export async function listSshCas(ctx: Context, actor: Actor): Promise<SshCaListRow[]> {
  authorize(sshCaPolicy, actor, 'read', undefined)
  return loadKeys(ctx.db)
}

/**
 * Sign with this key from now on. The other one stays, so this can be undone the same way.
 * Hosts that do not trust the key yet refuse the gateway. Admins, interactive session, recent
 * re-authentication.
 */
export async function activateSshCa(ctx: Context, actor: Actor, id: string): Promise<SshCaListRow> {
  authorize(sshCaPolicy, actor, 'update', undefined)
  assertStepUp(actor)
  return withTransaction(ctx, async (tx) => {
    await lockKeys(tx)
    const keys = await loadKeys(tx)
    const key = keys.find((k) => k.id === id)
    if (!key) throw new NotFoundError('SSH CA key not found')
    if (key.role === 'current') return key
    // Later than any earlier switch, whatever the clock says.
    const last = keys[0]!.activated_at?.getTime() ?? 0
    await tx.update(schema.sshCas).set({ activated_at: new Date(Math.max(Date.now(), last + 1)) }).where(eq(schema.sshCas.id, id))
    await recordEvent(ctx, eventFor(actor, 'ssh_cas.activate', subjectOf(id), { fingerprint: key.fingerprint, replaces: keys[0]!.fingerprint }), tx)
    return (await loadKeys(tx)).find((k) => k.id === id)!
  })
}

/** Delete a key that does not sign. There is no way back to it. Admins, interactive session, recent re-authentication. */
export async function deleteSshCa(ctx: Context, actor: Actor, id: string): Promise<void> {
  authorize(sshCaPolicy, actor, 'delete', undefined)
  assertStepUp(actor)
  await withTransaction(ctx, async (tx) => {
    await lockKeys(tx)
    const key = (await loadKeys(tx)).find((k) => k.id === id)
    if (!key) throw new NotFoundError('SSH CA key not found')
    if (key.role === 'current') throw new ConflictError('The gateway signs with this key. Switch to another one first.', 'ssh_ca_in_use')
    await tx.delete(schema.sshCas).where(eq(schema.sshCas.id, id))
    await recordEvent(ctx, eventFor(actor, 'ssh_cas.delete', subjectOf(id), { fingerprint: key.fingerprint }), tx)
  })
}

/** The key that signs right now, with its public half and its encrypted private one. */
export async function currentSshCa(db: Executor): Promise<{ ca: SshCaRow; key: SshCaKeyRow }> {
  const [ca] = await loadKeys(db)
  const [key] = ca ? await db.select().from(schema.sshCaKeys).where(eq(schema.sshCaKeys.ssh_ca_id, ca.id)) : []
  if (!ca || !key) throw new NotFoundError('There is no SSH CA key yet')
  return { ca, key }
}

/** What hosts put into the file `TrustedUserCAKeys` names: every key, one per line. Null while there is none. */
export async function publicSshCaKeys(ctx: Context): Promise<{ text: string; modified: Date } | null> {
  const keys = await loadKeys(ctx.db)
  if (!keys.length) return null
  return { text: keys.map((k) => `${k.public_key}\n`).join(''), modified: new Date(Math.max(...keys.map((k) => k.updated_at.getTime()))) }
}
