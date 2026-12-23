import { publicSshCaKeys } from '@certifly/core/ssh-cas'

/**
 * The SSH CA's public keys
 *
 * `GET /api/pki/ssh/ca.pub`: every key as an authorized_keys line (`text/plain`), for the file
 * sshd's `TrustedUserCAKeys` names. While the key is being replaced there are two, so a host
 * that fetched this file accepts the gateway before and after the switch. Public, no sign-in.
 */
export default defineEventHandler(async (event) => {
  await limit(event, 'sshHost', clientIp(event))
  const keys = await publicSshCaKeys(useContext())
  if (!keys) throw notFound()
  const body = sendPkiFile(event, keys.text, { type: 'text/plain; charset=utf-8', filename: 'ca.pub', modified: keys.modified })
  // Whoever fetches it after a new key was added must get that key.
  setResponseHeader(event, 'cache-control', 'no-cache')
  return body
})
