import { z } from 'zod'
import { MAX_ORGANIZATION, QUICK_START_TEMPLATES, quickStartCa } from '@certifly/core/ca-quick-start'

/**
 * Create a first CA with templates
 *
 * Creates a root (10 years), an issuing CA signed by it (5 years) and a template for each entry of
 * `templates`, all or nothing. The templates allow each of `domains` and every name below it; the
 * CAs themselves carry no name constraints. Admins only, from a recently re-authenticated session
 * (`reauth_required`); API keys are refused.
 */
export default defineRpc(
  z.object({
    organization: z.string().trim().min(1).max(MAX_ORGANIZATION),
    domains: z.array(z.string().trim().min(1).max(253)).min(1).max(50),
    templates: z.array(z.enum(QUICK_START_TEMPLATES)).max(QUICK_START_TEMPLATES.length),
  }),
  async (event, body) => {
    const { actor } = await requireAuth(event)
    const { root, issuing, templates } = await quickStartCa(useContext(), actor, body)
    const pick = ({ id, slug, name }: { id: string; slug: string; name: string }) => ({ id, slug, name })
    return { data: { root: pick(root), issuing: pick(issuing), templates: templates.map(pick) } }
  },
)
