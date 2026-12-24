import { execFileSync } from 'node:child_process'
import { X509Certificate } from 'node:crypto'
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'

import { INSTALL_SYSTEMS, installRootCommand, rootCertificateOf } from '../../app/utils/installRoot'

const dir = mkdtempSync(join(tmpdir(), 'install-root-'))
let pem = ''
const fingerprint_sha256 = '3fa2b1c09d'.padEnd(64, '0')

beforeAll(() => {
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-subj', '/CN=Test Root', '-keyout', join(dir, 'key'), '-out', join(dir, 'root.pem')], { stdio: 'ignore' })
  pem = readFileSync(join(dir, 'root.pem'), 'utf8')
})
afterAll(() => rmSync(dir, { recursive: true, force: true }))

describe('installing a root certificate', () => {
  it('takes the end of the chain, or the CA itself when it is the root', () => {
    expect(rootCertificateOf({ active_certificate: 'issuing', chain: ['intermediate', 'root'] })).toBe('root')
    expect(rootCertificateOf({ active_certificate: 'root', chain: [] })).toBe('root')
    expect(rootCertificateOf({ active_certificate: null, chain: [] })).toBeNull()
  })

  it('hands the exact certificate to the system', () => {
    // Stand-ins, so the test leaves the certificates this machine trusts alone.
    writeFileSync(join(dir, 'sudo'), '#!/bin/sh\nexec "$@"\n')
    writeFileSync(join(dir, 'security'), `#!/bin/sh\nfor last; do :; done\ncp "$last" "${dir}/installed.pem"\n`)
    for (const name of ['sudo', 'security']) chmodSync(join(dir, name), 0o755)
    const command = installRootCommand('macos', { pem, subject: 'CN=Test Root', fingerprint_sha256 })
    execFileSync('/bin/sh', ['-c', command], { env: { PATH: `${dir}:/usr/bin:/bin` } })
    expect(new X509Certificate(readFileSync(join(dir, 'installed.pem'))).fingerprint256).toBe(new X509Certificate(pem).fingerprint256)
  })

  it('names the file after the root and its fingerprint', () => {
    expect(installRootCommand('debian', { pem, subject: 'CN=Test Root, O=Test', fingerprint_sha256 })).toContain('/usr/local/share/ca-certificates/test-root-3fa2b1c0.crt')
    expect(installRootCommand('redhat', { pem, subject: 'CN=Test Root', fingerprint_sha256 })).toContain('/etc/pki/ca-trust/source/anchors/test-root-3fa2b1c0.pem')
  })

  it('never lets a name from a certificate reach the shell', () => {
    const plain = { pem, subject: 'CN=x', fingerprint_sha256 }
    for (const system of INSTALL_SYSTEMS) {
      const command = installRootCommand(system, { ...plain, subject: "CN='; touch /tmp/owned; $(id) `id` ../../x" })
      expect(command).not.toMatch(/touch \/|\$\(id\)|`|\.\.\/|owned;/)
      expect(command.split("'").length).toBe(installRootCommand(system, plain).split("'").length)
    }
  })
})
