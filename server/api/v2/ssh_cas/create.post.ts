import { z } from 'zod'
import { createSshCa } from '@certifly/core/ssh-cas'
import { presentSshCa } from '@certifly/core/ssh-presenters'

/**
 * Add an SSH CA key
 *
 * The SSH CA signs the short certificates gateways log in to hosts with. Its first key is made
 * by itself; add another one to replace it. The new key (`ed25519` by default, or `ecdsa-p256`
 * or `rsa-4096`) signs nothing until `ssh_cas.update` makes it current, so put it on the hosts
 * first. At most two keys exist at once (`ssh_ca_limit`). The private key never leaves certifly.
 * Admins only, from a recently re-authenticated session (`reauth_required`); API keys are refused.
 */
export default defineRpc(z.object({ key_algorithm: z.enum(['ed25519', 'ecdsa-p256', 'rsa-4096']).optional() }), async (event, body) => {
  const { actor } = await requireAuth(event)
  return { data: presentSshCa(actor, await createSshCa(useContext(), actor, body)) }
})
