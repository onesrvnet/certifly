import { type Executor, schema } from '@certifly/db'
import type { WrappedDataKey } from '@certifly/keyvault'
import { and, asc, eq, lt } from 'drizzle-orm'
import { eventFor, recordEvent, systemEvent, withTransaction } from './audit'
import { assertStepUp } from './auth/sessions'
import type { Context } from './context'
import { ConflictError, NotFoundError, ValidationError } from './errors'
import { type Actor, authorize, sshRecordingPolicy } from './policies'
import type { SshGatewayRow } from './ssh-gateways'

export type SshRecordingRow = typeof schema.sshRecordings.$inferSelect

export const SSH_RECORDING_KINDS = schema.sshRecordingKind.enumValues
export type SshRecordingKind = SshRecordingRow['kind']

export const RECORDING_RETENTION_SETTING = 'ssh.recording_retention_days'
export const RECORDING_RETENTION_DEFAULT_DAYS = 90
/** Plaintext of one chunk. */
export const MAX_RECORDING_CHUNK_BYTES = 512 * 1024
/** One channel, so a command that prints forever cannot fill the disk. */
export const MAX_RECORDING_BYTES = 512 * 1024 * 1024
/** How long after the end of a session the gateway may still deliver the rest. */
const LATE_CHUNKS_MS = 5 * 60 * 1000
/** Roughly how much one read answers with. */
const READ_BYTES = 1024 * 1024
const CLEANUP_BATCH = 500

const DAY_MS = 24 * 60 * 60 * 1000
const subjectOf = (id: string) => ({ type: 'ssh_recording', id })
const notFound = () => new NotFoundError('Recording not found')

export const recordingBinding = (id: string) => `ssh_recording:${id}`
export const recordingKey = (row: SshRecordingRow): WrappedDataKey => ({ kek_id: row.kek_id, wrapped_dek: row.wrapped_dek, dek_iv: row.dek_iv, dek_tag: row.dek_tag })

// ---------------------------------------------------------------------------------------------
// From the gateway

/** The gateway opened a channel in a recorded session. */
export async function createSshRecording(ctx: Context, gateway: SshGatewayRow, input: { session_id: string; kind: SshRecordingKind }): Promise<SshRecordingRow> {
  const { session_id, kind } = input
  const s = schema.sshSessions
  const [session] = await ctx.db.select().from(s).where(and(eq(s.id, session_id), eq(s.gateway_id, gateway.id)))
  if (!session) throw new NotFoundError('Session not found')
  if (session.status !== 'active' || !session.recorded) throw new ConflictError('This session is not being recorded', 'ssh_session_not_recorded')
  const id = crypto.randomUUID()
  // Tried before anything runs on the host: a full or read-only disk must refuse the session, not cut it off later.
  await ctx.recordings.write(id, 0, new Uint8Array())
  const key = await ctx.data_vault.createKey(recordingBinding(id))
  const [row] = await ctx.db.insert(schema.sshRecordings).values({ id, session_id, kind, ...key }).returning()
  return row!
}

/**
 * Add the next chunk. Chunks are numbered from 0 and come in order. Sending the last one again
 * is a retry after a lost answer and changes nothing, so the gateway can repeat until it knows
 * the chunk is stored. A chunk counts once the row says so; a file write that got no further is
 * overwritten by the next try.
 */
export async function appendSshRecording(ctx: Context, gateway: SshGatewayRow, input: { recording_id: string; index: number; data: Uint8Array; last?: boolean }): Promise<void> {
  if (input.data.byteLength > MAX_RECORDING_CHUNK_BYTES) throw new ValidationError(`A chunk can have at most ${MAX_RECORDING_CHUNK_BYTES} bytes`, 'recording_chunk_too_large')
  await withTransaction(ctx, async (tx) => {
    const r = schema.sshRecordings
    const s = schema.sshSessions
    const [found] = await tx.select({ recording: r, session: s }).from(r).innerJoin(s, eq(s.id, r.session_id)).where(and(eq(r.id, input.recording_id), eq(s.gateway_id, gateway.id))).for('update', { of: r })
    if (!found) throw notFound()
    const { recording, session } = found
    if (input.index === recording.chunk_count - 1) return
    if (recording.finished_at || (session.ended_at && session.ended_at.getTime() < Date.now() - LATE_CHUNKS_MS)) throw new ConflictError('This recording is closed', 'recording_closed')
    if (input.index !== recording.chunk_count) throw new ConflictError(`Expected chunk ${recording.chunk_count}`, 'recording_chunk_order')
    const sealed = await ctx.data_vault.sealChunk(recordingKey(recording), recordingBinding(recording.id), input.index, input.data)
    // Each chunk is preceded by its length.
    const framed = new Uint8Array(4 + sealed.byteLength)
    new DataView(framed.buffer).setUint32(0, sealed.byteLength)
    framed.set(sealed, 4)
    if (recording.file_bytes + framed.byteLength > MAX_RECORDING_BYTES) throw new ValidationError('The recording is too large', 'recording_too_large')
    await ctx.recordings.write(recording.id, recording.file_bytes, framed)
    await tx
      .update(r)
      .set({ file_bytes: recording.file_bytes + framed.byteLength, chunk_count: recording.chunk_count + 1, ...(input.last && { finished_at: new Date() }) })
      .where(eq(r.id, recording.id))
  })
}

// ---------------------------------------------------------------------------------------------
// For admins

/** The recordings of a session: one per shell or command, oldest first. */
export async function listSshRecordings(ctx: Context, actor: Actor, input: { session_id: string }): Promise<SshRecordingRow[]> {
  authorize(sshRecordingPolicy, actor, 'read', undefined)
  const r = schema.sshRecordings
  return ctx.db.select().from(r).where(eq(r.session_id, input.session_id)).orderBy(asc(r.created_at), asc(r.id))
}

export interface SshRecordingPart {
  text: string
  /** Where to go on: ask again from here, also while the session is still running. */
  next: { index: number; offset: number }
  /** Nothing follows, now or later. */
  complete: boolean
}

/**
 * Read a recording from a chunk on. Starting one is written to the audit log. `offset` is where
 * that chunk begins in the file, as the previous part said.
 */
export async function readSshRecording(ctx: Context, actor: Actor, input: { id: string; index?: number; offset?: number }): Promise<SshRecordingPart> {
  authorize(sshRecordingPolicy, actor, 'read', undefined)
  const r = schema.sshRecordings
  const s = schema.sshSessions
  const [found] = await ctx.db.select({ recording: r, session: s }).from(r).innerJoin(s, eq(s.id, r.session_id)).where(eq(r.id, input.id))
  if (!found) throw notFound()
  const { recording, session } = found
  let index = input.index ?? 0
  let offset = input.offset ?? 0
  if ((index === 0) !== (offset === 0) || index > recording.chunk_count || offset > recording.file_bytes) throw new ValidationError('There is no such part', 'recording_part')
  if (index === 0) await recordEvent(ctx, eventFor(actor, 'ssh_recordings.view', subjectOf(recording.id), { session_id: session.id, user_id: session.user_id, host_id: session.host_id }))

  const parts: Uint8Array[] = []
  let size = 0
  while (index < recording.chunk_count && size < READ_BYTES) {
    const header = await ctx.recordings.read(recording.id, offset, 4)
    const length = new DataView(header.buffer, header.byteOffset).getUint32(0)
    if (offset + 4 + length > recording.file_bytes) throw new ValidationError('There is no such part', 'recording_part')
    const plain = await ctx.data_vault.openChunk(recordingKey(recording), recordingBinding(recording.id), index, await ctx.recordings.read(recording.id, offset + 4, length))
    parts.push(plain)
    size += plain.byteLength
    offset += 4 + length
    index++
  }
  const over = !!recording.finished_at || (!!session.ended_at && session.ended_at.getTime() < Date.now() - LATE_CHUNKS_MS)
  return { text: Buffer.concat(parts).toString('utf8'), next: { index, offset }, complete: over && index === recording.chunk_count }
}

async function removeRecording(ctx: Context, row: SshRecordingRow, event: Parameters<typeof recordEvent>[1]) {
  // The key goes first: without it the file is noise, also when deleting the file fails.
  await withTransaction(ctx, async (tx) => {
    const [gone] = await tx.delete(schema.sshRecordings).where(eq(schema.sshRecordings.id, row.id)).returning({ id: schema.sshRecordings.id })
    if (gone) await recordEvent(ctx, event, tx)
  })
  await ctx.recordings.delete(row.id)
}

export async function deleteSshRecording(ctx: Context, actor: Actor, id: string): Promise<void> {
  authorize(sshRecordingPolicy, actor, 'delete', undefined)
  assertStepUp(actor)
  const [row] = await ctx.db.select().from(schema.sshRecordings).where(eq(schema.sshRecordings.id, id))
  if (!row) throw notFound()
  await removeRecording(ctx, row, eventFor(actor, 'ssh_recordings.delete', subjectOf(id), { session_id: row.session_id }))
}

export async function recordingRetentionDays(db: Executor): Promise<number> {
  const [row] = await db.select().from(schema.instanceSettings).where(eq(schema.instanceSettings.key, RECORDING_RETENTION_SETTING))
  return typeof row?.value === 'number' ? row.value : RECORDING_RETENTION_DEFAULT_DAYS
}

/** Delete recordings older than the retention setting. */
export async function deleteExpiredSshRecordings(ctx: Context, now = new Date()): Promise<number> {
  const days = await recordingRetentionDays(ctx.db)
  const r = schema.sshRecordings
  const rows = await ctx.db.select().from(r).where(lt(r.created_at, new Date(now.getTime() - days * DAY_MS))).orderBy(asc(r.created_at)).limit(CLEANUP_BATCH)
  for (const row of rows) await removeRecording(ctx, row, systemEvent('ssh_recordings.delete', subjectOf(row.id), { session_id: row.session_id, retention_days: days }))
  return rows.length
}

/**
 * Re-wrap the keys of recordings after a change of the master key. There can be many, so the
 * audit log gets one entry with the number.
 */
export async function rewrapSshRecordings(ctx: Context): Promise<number> {
  const r = schema.sshRecordings
  // One look per master key in use, not per recording.
  const used = await ctx.db.selectDistinctOn([r.kek_id]).from(r).orderBy(r.kek_id)
  let rewrapped = 0
  for (const sample of used) {
    if (!(await ctx.data_vault.needsRewrap(recordingKey(sample)))) continue
    const ids = await ctx.db.select({ id: r.id }).from(r).where(eq(r.kek_id, sample.kek_id))
    for (const { id } of ids) {
      await withTransaction(ctx, async (tx) => {
        const [row] = await tx.select().from(r).where(eq(r.id, id)).for('update')
        if (!row || !(await ctx.data_vault.needsRewrap(recordingKey(row)))) return
        const next = await ctx.data_vault.rewrap(recordingKey(row), recordingBinding(id))
        await tx.update(r).set({ kek_id: next.kek_id, wrapped_dek: next.wrapped_dek, dek_iv: next.dek_iv, dek_tag: next.dek_tag }).where(eq(r.id, id))
        rewrapped++
      })
    }
  }
  if (rewrapped) await recordEvent(ctx, systemEvent('ssh_recordings.rewrap', undefined, { count: rewrapped }))
  return rewrapped
}
