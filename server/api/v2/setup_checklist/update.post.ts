import { z } from 'zod'
import { CHECKLIST_ITEMS, getChecklist, updateChecklist } from '@certifly/core/setup-checklist'

/**
 * Update the "Get started" checklist
 *
 * Hide or show it (`visible`), or mark an optional item as not needed (`skip`, undone with
 * `unskip`). Skipping the SSH gateway skips the first host too. Applies to all admins.
 */
export default defineRpc(
  z.object({ visible: z.boolean().optional(), skip: z.enum(CHECKLIST_ITEMS).optional(), unskip: z.enum(CHECKLIST_ITEMS).optional() }),
  async (event, body) => {
    const { actor } = await requireAuth(event)
    const ctx = useContext()
    await updateChecklist(ctx, actor, body)
    return { data: await getChecklist(ctx, actor) }
  },
)
