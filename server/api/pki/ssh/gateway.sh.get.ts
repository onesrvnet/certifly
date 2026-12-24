import { sshGatewayScript } from '@certifly/core/ssh-gateway-script'

/**
 * The gateway install script
 *
 * `GET /api/pki/ssh/gateway.sh`: a POSIX shell script that downloads the SSH gateway and installs it as a
 * service with a setup token: `curl -fsSL <server>/api/pki/ssh/gateway.sh | sudo sh -s -- <token>`.
 * It contains no secrets. Public, no sign-in.
 */
export default defineEventHandler(async (event) => {
  await limit(event, 'sshHost', clientIp(event))
  setResponseHeaders(event, { 'content-type': 'text/x-shellscript; charset=utf-8', 'cache-control': 'no-cache' })
  return sshGatewayScript(useContext().base_url)
})
