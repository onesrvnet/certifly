import { type Executor, schema } from '@certifly/db'
import { eq, ne, or, sql } from 'drizzle-orm'
import { eventFor, recordEvent, withTransaction } from './audit'
import type { Context } from './context'
import { ValidationError } from './errors'
import { type Actor, authorize, settingsPolicy } from './policies'
import { CHECKLIST_SETTING } from './settings'
import { activeSignOn } from './sign-on'

/** What is left to do on a new instance, in a sensible order. */
export const CHECKLIST_ITEMS = ['ca', 'certificate', 'invite', 'alerts', 'sign_on', 'ssh_gateway', 'ssh_host'] as const
export type ChecklistItem = (typeof CHECKLIST_ITEMS)[number]

/** Without a CA and a certificate, certifly does nothing; everything else may not be needed. */
const REQUIRED: readonly ChecklistItem[] = ['ca', 'certificate']

export interface Checklist {
  visible: boolean
  items: { key: ChecklistItem; state: 'open' | 'done' | 'skipped'; optional: boolean }[]
}

interface Stored {
  visible: boolean
  skipped: ChecklistItem[]
}

/** Nothing stored means hidden: instances from before the checklist do not get one on their own. */
async function stored(db: Executor): Promise<Stored> {
  const [row] = await db.select().from(schema.instanceSettings).where(eq(schema.instanceSettings.key, CHECKLIST_SETTING))
  return (row?.value as Stored | undefined) ?? { visible: false, skipped: [] }
}

async function store(tx: Executor, value: Stored) {
  await tx.insert(schema.instanceSettings).values({ key: CHECKLIST_SETTING, value }).onConflictDoUpdate({ target: schema.instanceSettings.key, set: { value } })
}

/** Show the checklist on a new instance, in the transaction that creates the first admin. */
export const startChecklist = (tx: Executor) => store(tx, { visible: true, skipped: [] })

/** The checklist on the dashboard. Items count as done from what exists, so doing them elsewhere ticks them too. Admins only. */
export async function getChecklist(ctx: Context, actor: Actor): Promise<Checklist> {
  authorize(settingsPolicy, actor, 'read', undefined)
  const { visible, skipped } = await stored(ctx.db)
  if (!visible) return { visible, items: [] }

  const { certificateAuthorities, certificates, users, invites, alertRules, sshGateways, sshHosts } = schema
  const [found] = await ctx.db
    .select({
      ca: sql<boolean>`exists (select 1 from ${certificateAuthorities} where ${eq(certificateAuthorities.status, 'active')})`,
      certificate: sql<boolean>`exists (select 1 from ${certificates} where ${ne(certificates.source, 'import')})`,
      invite: sql<boolean>`${or(sql`(select count(*) from ${users}) > 1`, sql`exists (select 1 from ${invites})`)}`,
      alerts: sql<boolean>`exists (select 1 from ${alertRules} where ${eq(alertRules.enabled, true)})`,
      ssh_gateway: sql<boolean>`exists (select 1 from ${sshGateways})`,
      ssh_host: sql<boolean>`exists (select 1 from ${sshHosts})`,
    })
    .from(sql`(select 1) as one`)
  const done: Record<ChecklistItem, boolean> = { ...found!, sign_on: (await activeSignOn(ctx)) !== null }
  return {
    visible,
    items: CHECKLIST_ITEMS.map((key) => ({ key, state: done[key] ? 'done' : skipped.includes(key) ? 'skipped' : 'open', optional: !REQUIRED.includes(key) })),
  }
}

/** Hide or show the checklist for all admins, or mark an item as not needed. */
export async function updateChecklist(ctx: Context, actor: Actor, input: { visible?: boolean; skip?: ChecklistItem; unskip?: ChecklistItem }): Promise<void> {
  authorize(settingsPolicy, actor, 'update', undefined)
  if (input.skip && REQUIRED.includes(input.skip)) throw new ValidationError('This item cannot be skipped')
  await withTransaction(ctx, async (tx) => {
    const now = await stored(tx)
    const skipped = new Set(now.skipped)
    // Hosts are reached through a gateway only, so both go together.
    const withHosts = (key: ChecklistItem): ChecklistItem[] => (key === 'ssh_gateway' ? ['ssh_gateway', 'ssh_host'] : [key])
    if (input.skip) for (const key of withHosts(input.skip)) skipped.add(key)
    if (input.unskip) for (const key of withHosts(input.unskip)) skipped.delete(key)
    await store(tx, { visible: input.visible ?? now.visible, skipped: [...skipped] })
    await recordEvent(ctx, eventFor(actor, 'settings.update', undefined, { key: CHECKLIST_SETTING }), tx)
  })
}
