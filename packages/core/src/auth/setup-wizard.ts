import { type Executor, schema } from '@certifly/db'
import { eq } from 'drizzle-orm'
import { eventFor, recordEvent, withTransaction } from '../audit'
import type { Context } from '../context'
import { AuthorizationError, ConflictError } from '../errors'
import type { Actor } from '../policies'
import { startChecklist } from '../setup-checklist'
import { SETUP_SETTING } from '../settings'

/**
 * The steps the first admin goes through after creating their account. Where they stand is stored,
 * so leaving halfway continues at the same step. It only guides that one person: what they may do
 * is decided by the policies as always. Instances set up before this existed have nothing stored.
 */
export type SetupStep = 'passkey' | 'master_key' | 'email'

export interface SetupState {
  step: SetupStep
  /** False for email when this person could not sign in again without it, and for the master key. */
  can_skip: boolean
}

interface Progress {
  user_id: string
  step: SetupStep
}

async function progressOf(db: Executor, user_id: string): Promise<Progress | null> {
  const [row] = await db.select().from(schema.instanceSettings).where(eq(schema.instanceSettings.key, SETUP_SETTING))
  const progress = row?.value as Progress | undefined
  return progress?.user_id === user_id ? progress : null
}

/** Start the steps for the first admin and the checklist that follows them, in the transaction that creates them. Someone from an identity provider can sign in again without a passkey. */
export async function startSetup(tx: Executor, user_id: string, options: { has_identity: boolean }): Promise<void> {
  const value: Progress = { user_id, step: options.has_identity ? 'master_key' : 'passkey' }
  await tx.insert(schema.instanceSettings).values({ key: SETUP_SETTING, value }).onConflictDoUpdate({ target: schema.instanceSettings.key, set: { value } })
  await startChecklist(tx)
}

/** The step this person has to do next, or null when there is none for them. */
export async function setupState(ctx: Context, actor: Actor): Promise<SetupState | null> {
  if (actor.kind !== 'session') return null
  const progress = await progressOf(ctx.db, actor.id)
  return progress && stateOf(ctx, ctx.db, progress)
}

async function stateOf(ctx: Context, db: Executor, { step, user_id }: Progress): Promise<SetupState> {
  if (step !== 'email') return { step, can_skip: step === 'passkey' }
  // In development, mails go to the server's log, where the codes can be read.
  const can_skip = (await ctx.mailer.describe()).source === 'log' || (await hasPasskey(db, user_id)) || (await hasIdentity(db, user_id))
  return { step, can_skip }
}

/**
 * Finish or skip the current step and return the next one, null after the last. The passkey may be
 * skipped; email only by someone who can sign in without it, so nobody finishes setup locked out.
 */
export async function completeSetupStep(ctx: Context, actor: Actor, input: { step: SetupStep; skip?: boolean }): Promise<SetupState | null> {
  if (actor.kind !== 'session') throw new AuthorizationError()
  const mail = (await ctx.mailer.describe()).source
  return withTransaction(ctx, async (tx) => {
    const progress = await progressOf(tx, actor.id)
    if (!progress) throw new AuthorizationError('There is no setup for you to finish', 'setup_finished')
    // Done in another tab: tell this one where setup stands.
    if (progress.step !== input.step) return stateOf(ctx, tx, progress)

    let next: SetupStep | null
    if (progress.step === 'passkey') {
      if (!input.skip && !(await hasPasskey(tx, actor.id))) throw new ConflictError('Add a passkey first', 'setup_passkey_missing')
      next = 'master_key'
    } else if (progress.step === 'master_key') {
      if (input.skip) throw new ConflictError('This step cannot be skipped', 'setup_step_required')
      // A mail server from the environment leaves nothing to set up.
      next = mail === 'env' || mail === 'stored' ? null : 'email'
    } else {
      if (input.skip ? !(await stateOf(ctx, tx, progress)).can_skip : mail === 'none' || mail === 'log') throw new ConflictError('Set up email first: it is your only way to sign in', 'setup_email_missing')
      next = null
    }

    if (next) {
      await tx.update(schema.instanceSettings).set({ value: { ...progress, step: next } }).where(eq(schema.instanceSettings.key, SETUP_SETTING))
    } else {
      await tx.delete(schema.instanceSettings).where(eq(schema.instanceSettings.key, SETUP_SETTING))
      await recordEvent(ctx, eventFor(actor, 'setup.finish'), tx)
    }
    return next && stateOf(ctx, tx, { ...progress, step: next })
  })
}

async function hasPasskey(db: Executor, user_id: string) {
  const [row] = await db.select({ id: schema.passkeys.id }).from(schema.passkeys).where(eq(schema.passkeys.user_id, user_id)).limit(1)
  return !!row
}

async function hasIdentity(db: Executor, user_id: string) {
  const [row] = await db.select({ id: schema.userIdentities.id }).from(schema.userIdentities).where(eq(schema.userIdentities.user_id, user_id)).limit(1)
  return !!row
}
