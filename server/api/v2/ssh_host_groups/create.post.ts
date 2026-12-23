import { z } from 'zod'
import { createSshHostGroup, getSshHostGroup } from '@certifly/core/ssh-host-groups'
import { presentSshHostGroup } from '@certifly/core/ssh-presenters'

/**
 * Create an SSH host group
 *
 * A set of hosts with shared rules. The `slug` cannot change (`slug_taken`). `host_patterns` are
 * domain patterns such as `*.prod.corp`; a host can only join with names that match one.
 * `gateway_id` is the gateway people reach the hosts through. Sessions are recorded unless
 * `record_sessions` is false, and each needs an approval in the browser unless
 * `approval_ttl_seconds` (at most a day) lets an earlier one count. `key_policy` is `any`, `sk`
 * (a security key) or `sk_attested` (also a genuine Yubico attestation). `user_extensions` are
 * `permit-pty` (the default) and `permit-port-forwarding`; `force_command` runs instead of what
 * the person asked for, and `source_address` limits where they connect from. Admins, from a
 * recently re-authenticated session.
 */
export default defineRpc(
  z.object({ name: z.string().max(200), slug: z.string().max(100), ...sshHostGroupSettings }),
  async (event, body) => {
    const { actor } = await requireAuth(event)
    const ctx = useContext()
    const group = await createSshHostGroup(ctx, actor, body)
    return { data: presentSshHostGroup(actor, await getSshHostGroup(ctx, actor, group.id)) }
  },
)
