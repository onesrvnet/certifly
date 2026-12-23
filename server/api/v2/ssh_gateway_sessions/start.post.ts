import { z } from 'zod'
import { startSshSession } from '@certifly/core/ssh-sessions'
import { presentStartedSshSession } from '@certifly/core/ssh-presenters'

/**
 * Ask for an SSH session
 *
 * Called by a gateway when a person names a host. Checks their key, access rules and address, then
 * answers `pending` with the link and code to show, or `approved` when an earlier approval still
 * counts. Without `login` the person's own username is used, or the only login they have
 * (`ssh_login_required` lists them otherwise). Other errors: `ssh_key_not_registered`,
 * `ssh_host_not_found`, `ssh_host_ambiguous`, `ssh_login_not_allowed`, `ssh_key_policy`,
 * `ssh_source_address`.
 */
export default defineRpc(z.object({ public_key: sshPublicKeyLine, host: z.string().max(253), login: z.string().max(64).optional(), source_ip: z.string().max(64), client_version: z.string().max(500).optional() }), async (event, body) => {
  const gateway = await requireGateway(event)
  const ctx = useContext()
  return { data: presentStartedSshSession(ctx, await startSshSession(ctx, gateway, body)) }
})
