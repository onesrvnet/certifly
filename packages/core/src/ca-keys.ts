import { type Executor, schema } from '@certifly/db'
import type { EncryptedKeyRecord, GeneratedKey, KeyAlgorithm, Signer } from '@certifly/keyvault'
import { eq } from 'drizzle-orm'
import { recordEvent, systemEvent, withTransaction } from './audit'
import type { Context } from './context'
import { sshCaKeyBinding, sshCaKeyRecord } from './ssh-cas'
import { rewrapSshRecordings } from './ssh-recordings'

export type CaKeyRow = typeof schema.caKeys.$inferSelect

/**
 * The AAD both envelope layers are bound to. Naming the CA and the key row means a record
 * copied into another row (or another CA) no longer decrypts.
 */
export const caKeyBinding = (ca_id: string, key_id: string) => `ca_key:${ca_id}:${key_id}`

export function keyRecord(row: CaKeyRow): EncryptedKeyRecord {
  return {
    alg: row.alg,
    kek_id: row.kek_id,
    wrapped_dek: row.wrapped_dek,
    dek_iv: row.dek_iv,
    dek_tag: row.dek_tag,
    ciphertext: row.ciphertext,
    iv: row.iv,
    tag: row.tag,
  }
}

export interface NewCaKey {
  key_id: string
  generated: GeneratedKey
  signer: Signer
}

/** A fresh key for a CA, generated inside the key provider. The row is stored with `insertCaKey`. */
export async function generateCaKey(ctx: Context, ca_id: string, algorithm: KeyAlgorithm): Promise<NewCaKey> {
  const key_id = crypto.randomUUID()
  const binding = caKeyBinding(ca_id, key_id)
  const generated = await ctx.keys.generate(algorithm, binding)
  return { key_id, generated, signer: ctx.keys.signer(generated.record, binding, algorithm) }
}

export async function insertCaKey(db: Executor, ca_id: string, key: NewCaKey): Promise<CaKeyRow> {
  const { record, algorithm, public_key_spki } = key.generated
  const [row] = await db
    .insert(schema.caKeys)
    .values({ id: key.key_id, ca_id, key_source: 'local', algorithm, public_key_spki, ...record })
    .returning()
  return row!
}

/** Signs with a stored CA key. The key is decrypted only for each signature, inside the provider. */
export function caSigner(ctx: Context, row: CaKeyRow): Signer {
  return ctx.keys.signer(keyRecord(row), caKeyBinding(row.ca_id, row.id), row.algorithm as KeyAlgorithm)
}

/** The columns a re-wrap changes. */
const wrapping = (key: Pick<EncryptedKeyRecord, 'kek_id' | 'wrapped_dek' | 'dek_iv' | 'dek_tag'>) => ({ kek_id: key.kek_id, wrapped_dek: key.wrapped_dek, dek_iv: key.dek_iv, dek_tag: key.dek_tag })

/**
 * Re-wrap everything whose key is still wrapped under an older master key (X.509 and SSH CA
 * keys, session recordings), so that `CERTIFLY_MASTER_KEY_PREVIOUS` can be dropped afterwards.
 * Only the wrapped DEK changes; what it encrypts stays as it is. Safe to run again: rows
 * already current are skipped.
 */
export async function rewrapCaKeys(ctx: Context): Promise<{ rewrapped: number }> {
  return { rewrapped: (await rewrapX509Keys(ctx)) + (await rewrapSshKeys(ctx)) + (await rewrapSshRecordings(ctx)) }
}

async function rewrapX509Keys(ctx: Context): Promise<number> {
  const keys = ctx.keys
  if (!keys.needsRewrap || !keys.rewrap) return 0
  const t = schema.caKeys
  let rewrapped = 0
  for (const candidate of await ctx.db.select().from(t)) {
    if (!(await keys.needsRewrap(keyRecord(candidate)))) continue
    await withTransaction(ctx, async (tx) => {
      const [row] = await tx.select().from(t).where(eq(t.id, candidate.id)).for('update')
      if (!row || !(await keys.needsRewrap!(keyRecord(row)))) return
      const next = await keys.rewrap!(keyRecord(row), caKeyBinding(row.ca_id, row.id))
      await tx.update(t).set(wrapping(next)).where(eq(t.id, row.id))
      await recordEvent(ctx, systemEvent('ca_keys.rewrap', { type: 'ca_key', id: row.id }, { ca_id: row.ca_id, kek_id: next.kek_id }), tx)
      rewrapped++
    })
  }
  return rewrapped
}

async function rewrapSshKeys(ctx: Context): Promise<number> {
  const keys = ctx.keys
  if (!keys.needsRewrap || !keys.rewrap) return 0
  const t = schema.sshCaKeys
  let rewrapped = 0
  for (const candidate of await ctx.db.select().from(t)) {
    if (!(await keys.needsRewrap(sshCaKeyRecord(candidate)))) continue
    await withTransaction(ctx, async (tx) => {
      const [row] = await tx.select().from(t).where(eq(t.id, candidate.id)).for('update')
      if (!row || !(await keys.needsRewrap!(sshCaKeyRecord(row)))) return
      const next = await keys.rewrap!(sshCaKeyRecord(row), sshCaKeyBinding(row.ssh_ca_id, row.id))
      await tx.update(t).set(wrapping(next)).where(eq(t.id, row.id))
      await recordEvent(ctx, systemEvent('ca_keys.rewrap', { type: 'ssh_ca_key', id: row.id }, { ssh_ca_id: row.ssh_ca_id, kek_id: next.kek_id }), tx)
      rewrapped++
    })
  }
  return rewrapped
}
