import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { sshGatewayScript } from '../src/ssh-gateway-script'

/** The script with stand-ins for the network, root and the machine, and a gateway that notes how it was started. */
describe('the gateway install script', () => {
  let home: string
  const at = (...path: string[]) => join(home, ...path)
  const stub = (name: string, body: string) => {
    writeFileSync(at('stubs', name), `#!/bin/sh\n${body}\n`)
    chmodSync(at('stubs', name), 0o755)
  }
  beforeEach(() => {
    home = mkdtempSync(join(tmpdir(), 'certifly-gateway-'))
    for (const dir of ['stubs', 'release', 'program']) mkdirSync(at(dir))
    writeFileSync(at('program', 'certifly-gateway'), `#!/bin/sh\nprintf '%s\\n' "$@" > '${at('started')}'\n`)
    let sums = ''
    for (const arch of ['amd64', 'arm64']) {
      const name = `certifly-gateway_1.2.3_linux_${arch}.tar.gz`
      spawnSync('tar', ['-czf', at('release', name), '-C', at('program'), 'certifly-gateway'])
      sums += `${createHash('sha256').update(readFileSync(at('release', name))).digest('hex')}  ${name}\n`
    }
    writeFileSync(at('release', 'checksums.txt'), `${'0'.repeat(64)}  certifly_1.2.3_linux_amd64.tar.gz\n${sums}`)
    stub('id', 'echo 0')
    stub('uname', 'case "$1" in -m) echo "$MACHINE" ;; *) echo Linux ;; esac')
    stub('systemctl', '')
    stub('sha256sum', 'shasum -a 256 "$1" 2>/dev/null || /usr/bin/sha256sum "$1"')
    stub('curl', `echo "$4" >> '${at('asked')}'\ncp '${at('release')}'/"\${4##*/}" "$3"`)
  })
  afterEach(() => rmSync(home, { recursive: true, force: true }))

  const run = (args: string[], machine = 'x86_64') => {
    const result = spawnSync('sh', ['-s', '--', ...args], {
      input: sshGatewayScript('https://pki.example.com/'),
      encoding: 'utf8',
      env: { PATH: `${at('stubs')}:${process.env.PATH}`, MACHINE: machine, CERTIFLY_RELEASES: 'https://releases.test', CERTIFLY_BIN_DIR: at('bin') },
    })
    return { status: result.status, out: result.stdout + result.stderr }
  }

  it.each([['x86_64', 'amd64'], ['aarch64', 'arm64']])('installs the latest release for %s', (machine, arch) => {
    expect(run(['the-token', '--listen', ':22'], machine)).toEqual({ status: 0, out: 'Downloading certifly-gateway 1.2.3\n' })
    expect(readFileSync(at('asked'), 'utf8')).toBe(`https://releases.test/latest/download/checksums.txt\nhttps://releases.test/download/v1.2.3/certifly-gateway_1.2.3_linux_${arch}.tar.gz\n`)
    expect(readFileSync(at('started'), 'utf8').trim().split('\n')).toEqual(['install', '--server', 'https://pki.example.com', 'the-token', '--listen', ':22'])
  })

  it('installs nothing that does not match its checksum', () => {
    writeFileSync(at('release', 'certifly-gateway_1.2.3_linux_amd64.tar.gz'), 'something else')
    const { status, out } = run(['the-token'])
    expect(status).toBe(1)
    expect(out).toContain('does not match its checksum')
    expect(existsSync(at('bin'))).toBe(false)
  })

  it('says what is missing', () => {
    expect(run([]).out).toContain('give the setup token')
    expect(run(['the-token'], 'riscv64').out).toContain('no gateway for riscv64')
    stub('id', 'echo 1000')
    expect(run(['the-token'])).toEqual({ status: 1, out: 'certifly: run this as root\n' })
    expect(existsSync(at('started'))).toBe(false)
  })
})
