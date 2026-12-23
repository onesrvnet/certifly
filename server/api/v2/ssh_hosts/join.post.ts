import { z } from 'zod'
import { joinSshHost } from '@certifly/core/ssh-hosts'

/**
 * Register a host with a join token
 *
 * Called by the setup script (`/api/pki/ssh/join.sh`) once sshd is set up. No sign-in: the
 * single-use `cfj_` token (`invalid_token` when unknown, spent or expired) is the credential;
 * repeating the call with the same token and keys answers the same. `hostnames` must match the
 * host group's patterns (`host_name_not_allowed`) and be free (`hostname_taken`); `public_keys`
 * are the host's public keys from /etc/ssh/ssh_host_*_key.pub (`ssh_key_type`). The gateway
 * connects to `address` (the first host name when left out) on `port` (22). Nobody can use the
 * name of one of the `system_accounts` as their own username on this host.
 */
export default defineRpc(
  z.object({
    token: z.string().min(1).max(200),
    hostnames: z.array(z.string().max(253)).min(1).max(20),
    public_keys: z.array(sshPublicKeyLine).min(1).max(10),
    address: z.string().max(253).nullable().optional(),
    port: z.number().int().optional(),
    system_accounts: z.array(z.string().max(256)).max(2000).optional(),
  }),
  async (event, body) => {
    await limit(event, 'sshHost', clientIp(event))
    const { host, host_group } = await joinSshHost(useContext(), { ...body, ip: requestIp(event) })
    return { data: { id: host.id, name: host.name, host_group } }
  },
)
