import { sshJoinScript } from '@certifly/core/ssh-join-script'

/**
 * The host setup script
 *
 * `GET /api/pki/ssh/join.sh`: a POSIX shell script that sets up sshd for the gateway and
 * registers the host with a join token: `curl -fsSL <server>/api/pki/ssh/join.sh | sh -s -- <token>`.
 * It contains no secrets. Public, no sign-in.
 */
export default defineEventHandler(async (event) => {
  await limit(event, 'sshHost', clientIp(event))
  setResponseHeaders(event, { 'content-type': 'text/x-shellscript; charset=utf-8', 'cache-control': 'no-cache' })
  return sshJoinScript(useContext().base_url)
})
