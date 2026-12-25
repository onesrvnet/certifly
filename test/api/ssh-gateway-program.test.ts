import { type ChildProcess, spawn, spawnSync } from 'node:child_process'
import { createHash, randomBytes } from 'node:crypto'
import { chmodSync, copyFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { connect, createServer } from 'node:net'
import { userInfo } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { setup, url } from '@nuxt/test-utils/e2e'
import { afterAll, beforeEach, describe, expect, it, vi } from 'vitest'
import { addUser, type Client, query, resetState, serverOptions, setupAdmin, userId } from '../helpers'
import { hasSshKeygen, sshWorkdir } from '../support/ssh'

const SSHD = '/usr/sbin/sshd'
const hasGo = !spawnSync('go', ['version']).error
const ME = userInfo().username

const work = sshWorkdir()
const running = new Set<ChildProcess>()
afterAll(async () => {
  for (const child of running) child.kill('SIGKILL')
  work.cleanup()
})

function start(command: string, args: string[], env: Record<string, string> = {}) {
  const child = spawn(command, args, { env: { ...process.env, ...env }, stdio: ['pipe', 'pipe', 'pipe'] })
  running.add(child)
  const chunks: Buffer[] = []
  const out = { stderr: '' }
  child.stdout.on('data', (chunk: Buffer) => chunks.push(chunk))
  child.stderr.on('data', (chunk: Buffer) => (out.stderr += chunk.toString()))
  const done = new Promise<{ code: number | null; stdout: Buffer; stderr: string }>((resolve) =>
    child.on('close', (code) => {
      running.delete(child)
      resolve({ code, stdout: Buffer.concat(chunks), stderr: out.stderr })
    }),
  )
  return { child, done, stderr: () => out.stderr, stdout: () => Buffer.concat(chunks).toString() }
}

/** What a terminal shows, without the colours. */
const shown = (text: string) => text.replace(/\x1b\[[0-9;:]*m/g, '')

async function until<T>(what: string, check: () => T | Promise<T>, ms = 15_000): Promise<NonNullable<T>> {
  for (const end = Date.now() + ms; ; ) {
    const value = await check()
    if (value) return value
    if (Date.now() > end) throw new Error(`Waited too long for ${what}`)
    await new Promise((r) => setTimeout(r, 50))
  }
}

const freePort = () =>
  new Promise<number>((resolve) => {
    const server = createServer().listen(0, '127.0.0.1', () => {
      const { port } = server.address() as { port: number }
      server.close(() => resolve(port))
    })
  })

/** The gateway program between a real ssh client and a real sshd, with this instance deciding. */
describe.skipIf(!hasSshKeygen || !hasGo || !existsSync(SSHD))('the ssh gateway program', async () => {
  // The program follows links only on the server it talks to, so URL has to name the real port.
  const port = await freePort()
  process.env.URL = `http://127.0.0.1:${port}`
  await setup({ ...serverOptions, port, env: { URL: process.env.URL } })
  beforeEach(resetState)
  vi.setConfig({ testTimeout: 90_000 })

  const program = join(work.dir, 'certifly-gateway')
  const built = spawnSync('go', ['build', '-o', program, './cmd/certifly-gateway'], { cwd: fileURLToPath(new URL('../../cli', import.meta.url)), encoding: 'utf8' })
  if (built.status !== 0) throw new Error(built.stderr)

  let worlds = 0
  async function world() {
    const n = worlds++
    const admin = await setupAdmin()
    const dev = await addUser(admin, 'dev@example.com', 'viewer')
    // The first gateway comes with the CA key.
    const created = (await admin.rpc('ssh_gateways.create', { name: 'Jump', public_host: '127.0.0.1', source_addresses: ['127.0.0.1'] })).body.data
    const caKeys = await (await fetch(url('/api/pki/ssh/ca.pub'))).text()

    const hostKey = work.keygen(`host-${n}`)
    const sshdPort = await freePort()
    const config = work.write(
      `sshd-${n}`,
      [
        `Port ${sshdPort}`,
        'ListenAddress 127.0.0.1',
        `HostKey ${hostKey.path}`,
        `PidFile ${join(work.dir, `sshd-${n}.pid`)}`,
        `TrustedUserCAKeys ${work.write(`ca-${n}.pub`, caKeys)}`,
        'AuthorizedKeysFile none',
        'PasswordAuthentication no',
        'KbdInteractiveAuthentication no',
        'UsePAM no',
        'StrictModes no',
        'Subsystem sftp internal-sftp',
        '',
      ].join('\n'),
    )
    const sshd = start(SSHD, ['-D', '-e', '-f', config])
    await until('sshd', () => sshd.stderr().includes('Server listening'))

    const state = join(work.dir, `state-${n}`)
    const run = (token: string) => {
      const gateway = start(program, ['run', '--server', url('/').replace(/\/$/, ''), '--listen', '127.0.0.1:0', '--state', state], { CERTIFLY_SETUP_TOKEN: token })
      return { ...gateway, port: () => until('the gateway', () => gateway.stderr().match(/listen=127\.0\.0\.1:(\d+)/)?.[1]) }
    }
    const gateway = run(created.setup_token)

    const hostGroup = (await admin.rpc('ssh_host_groups.create', { name: 'Prod', slug: 'prod', host_patterns: ['*.prod.corp'], user_extensions: ['permit-pty'], gateway_id: created.id })).body.data
    const host = (await admin.rpc('ssh_hosts.create', { host_group_id: hostGroup.id, hostnames: ['web1.prod.corp'], public_keys: [hostKey.pub], address: '127.0.0.1', port: sshdPort })).body.data
    const group = (await admin.rpc('groups.create', { name: 'Developers' })).body.data
    await admin.rpc('group_members.create', { group_id: group.id, user_id: await userId(dev) })
    await admin.rpc('ssh_access_rules.create', { host_group_id: hostGroup.id, group_id: group.id, logins: [ME] })
    const key = work.keygen(`key-${n}`)
    await dev.rpc('ssh_user_keys.create', { name: 'Laptop', public_key: key.pub })

    /** Runs ssh through the gateway and answers the request for approval, as the person would in the browser. */
    async function ssh(command: string[], options: { answer?: 'approve' | 'deny'; user?: string; key?: string; args?: string[]; port?: string; program?: (options: string[], port: string) => [string, string[]] } = {}) {
      const port = options.port ?? (await gateway.port())
      const args = ['-F', 'none', '-i', options.key ?? key.path]
      for (const o of ['IdentitiesOnly=yes', 'IdentityAgent=none', 'StrictHostKeyChecking=no', `UserKnownHostsFile=${join(work.dir, `known-${n}`)}`, 'LogLevel=INFO']) args.push('-o', o)
      const client = options.program ? start(...options.program(args, port)) : start('ssh', [...args, '-p', port, ...(options.args ?? []), `${options.user ?? 'web1'}@127.0.0.1`, ...command])
      const answered = answer(client, options)
      return { ...client, id: await answered }
    }
    async function answer(client: ReturnType<typeof start>, options: { answer?: 'approve' | 'deny' } = {}) {
      let over = false
      void client.done.then(() => (over = true))
      const id = await until('the approval link', () => over || (client.stderr() + client.stdout()).match(/\/ssh\/sessions\/([0-9a-f-]+)\/approve/)?.[1])
      if (typeof id === 'string') expect((await dev.rpc(`ssh_session_requests.${options.answer ?? 'approve'}`, { id })).status).toBe(200)
      return typeof id === 'string' ? id : ''
    }
    const session = async (id: string) => (await admin.rpc('ssh_sessions.get', { id })).body.data
    const keyExchange = (id: string) => until('the key exchanges', async () => (await session(id)).key_exchange)
    const ended = (id: string) => until('the end of the session', async () => ((s) => s.status === 'ended' && s)(await session(id)))
    /** Everything the recordings of a session hold. */
    async function recordings(id: string) {
      const list = (await admin.rpc('ssh_recordings.list', { session_id: id })).body.data as { id: string; finished_at: string | null }[]
      return Promise.all(
        list.map(async (r) => {
          let text = ''
          for (let next = {}; ; ) {
            const part = (await admin.rpc('ssh_recordings.get', { id: r.id, ...next })).body.data
            text += part.text
            next = part.next
            if (part.complete || !part.text) break
          }
          const [header, ...events] = text.trimEnd().split('\n').map((line) => JSON.parse(line))
          return { header, events: events as [number, string, string][], output: events.filter((e) => e[1] === 'o').map((e) => e[2]).join(''), finished: r.finished_at !== null }
        }),
      )
    }
    return { keyExchange, admin, key, dev: dev as Client, created, gateway, run, host, hostGroup, ssh, answer, session, ended, recordings }
  }

  /** Another sshd that knows nothing of certifly yet, and the join script pointed at it. */
  async function freshHost(name: string, lines: string[] = []) {
    const dir = join(work.dir, name)
    mkdirSync(dir)
    const hostKey = work.keygen(`${name}-key`)
    const sshdPort = await freePort()
    const config = join(dir, 'sshd_config')
    const before = [`Port ${sshdPort}`, 'ListenAddress 127.0.0.1', `HostKey ${hostKey.path}`, `PidFile ${join(dir, 'sshd.pid')}`, 'AuthorizedKeysFile none', 'PasswordAuthentication no', 'KbdInteractiveAuthentication no', 'UsePAM no', 'StrictModes no', ...lines, ''].join('\n').replaceAll('@DIR@', dir)
    writeFileSync(config, before)
    const script = async (args: string[]) => {
      const text = await (await fetch(url('/api/pki/ssh/join.sh'))).text()
      const child = start('sh', ['-s', '--', ...args], { CERTIFLY_SSH_DIR: dir, CERTIFLY_SSHD: SSHD })
      child.child.stdin!.end(text)
      return child.done
    }
    return { dir, config, before, sshdPort, script }
  }

  it.each([
    ['reads sshd_config.d', ['Include @DIR@/sshd_config.d/*.conf']],
    ['does not', []],
  ])('sets up a host with the join script when sshd %s, and logs in to it', async (_, lines) => {
    const w = await world()
    const host = await freshHost(`joined-${worlds}`, lines)
    const token = (await w.admin.rpc('ssh_join_tokens.create', { host_group_id: w.hostGroup.id })).body.data.token
    const { code, stdout, stderr } = await host.script([token, '--name', 'New1.prod.corp', '--address', '127.0.0.1'])
    expect({ code, stderr }, stdout.toString()).toEqual({ code: 0, stderr: '' })
    expect(readFileSync(host.config, 'utf8') === host.before).toBe(lines.length > 0)
    const [joined] = (await w.admin.rpc('ssh_hosts.list', { query: 'new1' })).body.data
    expect(joined).toMatchObject({ hostnames: ['new1.prod.corp'], address: '127.0.0.1', port: host.sshdPort, system_accounts: expect.arrayContaining(['root']) })
    // Running it again changes nothing.
    const written = readFileSync(host.config, 'utf8')
    const second = (await w.admin.rpc('ssh_join_tokens.create', { host_group_id: w.hostGroup.id })).body.data.token
    expect((await host.script([second, '--name', 'new1.prod.corp', '--address', '127.0.0.1'])).code).toBe(0)
    expect(readFileSync(host.config, 'utf8')).toBe(written)

    const sshd = start(SSHD, ['-D', '-e', '-f', host.config])
    await until('sshd', () => sshd.stderr().includes('Server listening'))
    const client = await w.ssh(['echo hello from the new host'], { user: `${ME}+new1` })
    const result = await client.done
    expect(result.stdout.toString(), result.stderr + sshd.stderr()).toBe('hello from the new host\n')
  })

  it('leaves a host as it was when joining fails', async () => {
    const w = await world()
    const host = await freshHost(`refused-${worlds}`)
    const untouched = () => {
      expect(readFileSync(host.config, 'utf8')).toBe(host.before)
      expect(existsSync(join(host.dir, 'certifly_ca.pub'))).toBe(false)
      expect(existsSync(join(host.dir, 'sshd_config.d', '50-certifly.conf'))).toBe(false)
    }
    const token = (await w.admin.rpc('ssh_join_tokens.create', { host_group_id: w.hostGroup.id })).body.data.token
    const refused = await host.script([token, '--name', 'web1.elsewhere.corp'])
    expect(refused.code).toBe(1)
    expect(refused.stderr).toMatch(/refused: .*elsewhere/)
    untouched()
    expect((await host.script(['cfj_wrong', '--name', 'new2.prod.corp'])).code).toBe(1)
    untouched()
    // The same token still works once the name is right.
    expect((await host.script([token, '--name', 'new2.prod.corp'])).code).toBe(0)

    // An sshd that already decides about certificates in its own way is not overruled.
    const own = await freshHost(`own-${worlds}`, ['TrustedUserCAKeys /etc/ssh/other_ca.pub'])
    const kept = await own.script([token, '--name', 'new3.prod.corp'])
    expect(kept.code).toBe(1)
    expect(kept.stderr).toContain('/etc/ssh/other_ca.pub')
    expect(readFileSync(own.config, 'utf8')).toBe(own.before)
  })

  it('runs a command after approval, passes on how it ended and records what it showed', async () => {
    const w = await world()
    const client = await w.ssh(['echo grüße; echo oops >&2; exit 7'], { user: `${ME}+web1` })
    const { code, stdout, stderr } = await client.done
    expect({ code, stdout: stdout.toString() }, stderr).toEqual({ code: 7, stdout: 'grüße\n' })
    expect(stderr).toContain('oops')
    expect(stderr).toMatch(new RegExp(`Host   web1\\.prod\\.corp\\s+Login  ${ME}\\s+Code   \\w{4}-\\w{4}`))
    expect(await w.ended(client.id)).toMatchObject({ end_reason: 'closed', recorded: true })
    const local = await w.keyExchange(client.id)
    expect(local.client_quantum_safe).toBe(local.client.startsWith('mlkem'))
    expect(local.host_quantum_safe).toBe(local.host.startsWith('mlkem'))

    // A client that only knows the old way still gets in.
    const old = await w.ssh(['true'], { user: `${ME}+web1`, args: ['-oKexAlgorithms=curve25519-sha256'] })
    expect((await old.done).code).toBe(0)
    expect(await w.keyExchange(old.id)).toMatchObject({ client: 'curve25519-sha256', client_quantum_safe: false })

    const [recording, ...others] = await w.recordings(client.id)
    expect(others).toEqual([])
    expect(recording).toMatchObject({ finished: true, header: { version: 2, command: 'echo grüße; echo oops >&2; exit 7' } })
    expect(recording!.output).toContain('grüße')
    expect(recording!.output).toContain('oops')
  })

  it('carries an interactive shell and can be watched while it runs', async () => {
    const w = await world()
    const client = await w.ssh([], { args: ['-tt'] })
    client.child.stdin!.write('echo first-$((40+2))\n')
    await until('output', () => client.stdout().includes('first-42'))
    expect(shown(client.stderr())).toContain('● Recorded')
    await until('the live recording', async () => (await w.recordings(client.id))[0]?.output.includes('first-42'))
    expect((await w.recordings(client.id))[0]!.finished).toBe(false)
    client.child.stdin!.write('exit 3\n')
    expect((await client.done).code).toBe(3)
    await w.ended(client.id)
    expect((await w.recordings(client.id))[0]).toMatchObject({ finished: true, header: { env: { TERM: expect.any(String) } } })
  })

  it('carries large binary output unchanged, both ways, and records only the start of it', async () => {
    const w = await world()
    const data = randomBytes(20 * 1024 * 1024)
    const client = await w.ssh(['cat'])
    client.child.stdin!.end(data)
    const { code, stdout } = await client.done
    expect(code).toBe(0)
    expect(createHash('sha256').update(stdout).digest('hex')).toBe(createHash('sha256').update(data).digest('hex'))
    await w.ended(client.id)
    const [recording] = await w.recordings(client.id)
    expect(recording!.output).toMatch(/the rest of the output was not recorded\]\r\n$/)
    expect(recording!.finished).toBe(true)
  })

  it('opens a shell from the command line and from the terminal interface', async () => {
    const w = await world()
    const n = worlds
    const certifly = join(work.dir, 'certifly')
    const built = spawnSync('go', ['build', '-o', certifly, '.'], { cwd: fileURLToPath(new URL('../../cli', import.meta.url)), encoding: 'utf8' })
    expect(built.status, built.stderr).toBe(0)
    expect((await w.admin.rpc('ssh_gateways.update', { id: w.created.id, public_port: Number(await w.gateway.port()) })).status).toBe(200)

    // A home of its own, with the registered key and a stand-in for the program that opens the browser.
    const home = join(work.dir, `home-${n}`)
    mkdirSync(join(home, '.ssh'), { recursive: true, mode: 0o700 })
    for (const end of ['', '.pub']) copyFileSync(w.key.path + end, join(home, '.ssh', `id_ed25519${end}`))
    chmodSync(join(home, '.ssh', 'id_ed25519'), 0o600)
    const opened = join(home, 'opened')
    for (const name of ['open', 'xdg-open']) {
      writeFileSync(join(home, name), `#!/bin/sh\necho "$1" >> '${opened}'\n`)
      chmodSync(join(home, name), 0o755)
    }
    const env = { HOME: home, CERTIFLY_CONFIG_DIR: join(home, 'cfg'), CERTIFLY_SESSION_FILE: '1', SSH_AUTH_SOCK: '', SSH_CONNECTION: '', DISPLAY: ':none', TERM: 'xterm-256color', PATH: `${home}:${process.env.PATH}` }

    const login = start(certifly, ['login', '--plain', '--server', url('/').replace(/\/$/, '')], env)
    const login_id = await until('the sign-in link', () => {
      if (login.child.exitCode) throw new Error(login.stderr())
      return login.stdout().match(/\/cli\/login\/([0-9a-f-]+)/)?.[1]
    })
    expect((await w.dev.rpc('cli_logins.approve', { login_id })).status).toBe(200)
    const signedIn = await login.done
    expect(signedIn.code, signedIn.stderr).toBe(0)
    expect(signedIn.stdout.toString()).toContain('SSH key: Laptop')

    const command = start(certifly, ['ssh', 'web1.prod.corp', '--', 'echo from-the-cli; exit 5'], env)
    await w.answer(command)
    const ran = await command.done
    expect({ code: ran.code, stdout: ran.stdout.toString() }, ran.stderr).toEqual({ code: 5, stdout: 'from-the-cli\n' })

    // `script` gives the interface a terminal; sizes come from stty. It gets its input through
    // cat, because on macOS it refuses the socket that Node uses for stdin.
    const inside = `stty cols 110 rows 30; exec '${certifly}'`
    const terminal = process.platform === 'darwin' ? 'script -q /dev/null sh -c "$INSIDE"' : 'script -qec "$INSIDE" /dev/null'
    const screen = start('sh', ['-c', `cat | ${terminal}`], { ...env, INSIDE: inside })
    const type = (keys: string) => screen.child.stdin!.write(keys)
    await until('the list of hosts', () => screen.stdout().includes('web1.prod.corp'))
    type('\r')
    const link = await until('the browser', () => existsSync(opened) && readFileSync(opened, 'utf8').match(/\/ssh\/sessions\/([0-9a-f-]+)\/approve/)?.[1])
    await until('the code', () => /[A-Z0-9]( [A-Z0-9]){3} - /.test(screen.stdout()))
    expect((await w.dev.rpc('ssh_session_requests.approve', { id: link })).status).toBe(200)
    await until('the shell', () => shown(screen.stdout()).includes('● Recorded'))
    type('echo tui-$((40+2)); stty size\r')
    await until('output', () => screen.stdout().includes('tui-42') && screen.stdout().includes('30 110'))
    type('exit 3\r')
    await until('the list again', () => /web1\.prod\.corp, \d+ s/.test(screen.stdout()))
    expect(await w.ended(String(link))).toMatchObject({ end_reason: 'closed', recorded: true })
    type('q')
    screen.child.stdin!.end()
    expect((await screen.done).code).toBe(0)
    expect(JSON.parse(readFileSync(join(home, 'cfg', 'history.json'), 'utf8')).recent).toMatchObject([{ host_id: w.host.id, login: ME }])
  })

  it('says why a connection is refused', async () => {
    const w = await world()
    const refused = async (...args: Parameters<typeof w.ssh>) => {
      const result = await (await w.ssh(...args)).done
      expect(result.code).toBe(255)
      return result.stderr
    }
    expect(await refused(['true'], { answer: 'deny' })).toContain('The connection was denied.')
    expect(await refused(['true'], { user: 'nope' })).toContain('There is no host with this name that you can reach.')
    expect(await refused(['true'], { user: 'root+web1' })).toContain('You cannot log in to this host with this name.')
    expect(await refused(['true'], { key: work.keygen(`stranger-${worlds}`).path })).toContain('none of your SSH keys is registered')
    // Port forwarding needs the switch of the host group.
    expect(await refused([], { args: ['-W', '127.0.0.1:22'] })).toContain('port forwarding is not allowed for this host')
    // Another host key than the one certifly has.
    await w.admin.rpc('ssh_hosts.update', { id: w.host.id, public_keys: [work.keygen(`other-${worlds}`).pub] })
    const client = await w.ssh(['true'])
    expect((await client.done).stderr).toMatch(/shows a new host key, ED25519 SHA256:\S+\. Ask an operator or admin to accept it\./)
    expect(await w.ended(client.id)).toMatchObject({ end_reason: 'host_key_changed' })
  })

  it('asks about a new host key in the terminal, and saves it once an operator accepts it', async () => {
    const w = await world()
    await w.admin.rpc('users.update', { id: await userId(w.dev), role: 'operator' })
    const right = w.host.public_keys as string[]
    const wrong = async () => {
      const keys = [work.keygen(`wrong-${randomBytes(4).toString('hex')}`).pub.split(' ').slice(0, 2).join(' ')]
      expect((await w.admin.rpc('ssh_hosts.update', { id: w.host.id, public_keys: keys })).status).toBe(200)
      return keys
    }
    const saved = async () => (await w.admin.rpc('ssh_hosts.get', { id: w.host.id })).body.data.public_keys
    const pause = () => new Promise((resolve) => setTimeout(resolve, 700))

    // Without a terminal nobody can be asked.
    let keys = await wrong()
    expect((await (await w.ssh(['true'])).done).stderr).toContain('Connect with a terminal to accept it.')

    // "No" is selected at first; after it the person can close the screen.
    const refused = await w.ssh([], { args: ['-tt'] })
    await until('the question', () => refused.stdout().includes('Accept and save it?'))
    await pause()
    refused.child.stdin!.write('\r')
    await until('the refusal', () => refused.stdout().includes('accepted'))
    refused.child.stdin!.write('\x03')
    const { code, stderr } = await refused.done
    expect(code).toBe(255)
    expect(stderr).toContain('was not accepted.')
    expect(await w.ended(refused.id)).toMatchObject({ end_reason: 'host_key_changed' })
    expect(await saved()).toEqual(keys)

    const accepted = await w.ssh([], { args: ['-tt'] })
    await until('the question', () => accepted.stdout().includes('Accept and save it?'))
    await pause()
    accepted.child.stdin!.write('\t\r')
    await until('the shell', () => shown(accepted.stderr()).includes('● Recorded'))
    accepted.child.stdin!.write('echo in-$((40+2)); exit 3\n')
    const shell = await accepted.done
    expect(shell.code, shell.stderr).toBe(3)
    expect(shell.stdout.toString()).toContain('in-42')
    expect(await saved()).toEqual(right)

    // A key of a kind that certifly did not have for the host is found too.
    keys = [work.keygen(`rsa-${worlds}`, ['-t', 'rsa', '-b', '3072']).pub]
    expect((await w.admin.rpc('ssh_hosts.update', { id: w.host.id, public_keys: keys })).status).toBe(200)
    const other = await w.ssh([], { args: ['-tt'] })
    await until('the question', () => other.stdout().includes('Accept and save it?'))
    expect(other.stdout()).toContain('ED25519')
    other.child.kill()
    await other.done
  })

  it('stays when the host cannot be reached and tries again on the same approval', async () => {
    const w = await world()
    const { port } = w.host
    await w.admin.rpc('ssh_hosts.update', { id: w.host.id, port: await freePort() })
    const client = await w.ssh([], { args: ['-tt'] })
    await until('the problem', () => client.stdout().includes('reached'))
    expect(await w.session(client.id)).toMatchObject({ status: 'active' })
    await w.admin.rpc('ssh_hosts.update', { id: w.host.id, port })
    client.child.stdin!.write('\r')
    await until('the shell', () => shown(client.stderr()).includes('● Recorded'))
    client.child.stdin!.write('exit 3\n')
    expect((await client.done).code).toBe(3)
    expect(await w.ended(client.id)).toMatchObject({ end_reason: 'closed' })

    await w.admin.rpc('ssh_hosts.update', { id: w.host.id, port: await freePort() })
    const second = await w.ssh([], { args: ['-tt'] })
    await until('the problem', () => second.stdout().includes('reached'))
    second.child.stdin!.write('\x03')
    const { code, stderr } = await second.done
    expect({ code, stderr }).toMatchObject({ code: 255, stderr: expect.stringContaining('cannot be reached.') })
    expect(await w.ended(second.id)).toMatchObject({ end_reason: 'host_unreachable' })
  })

  it('closes a session when an admin ends it or the recording fails', async () => {
    const w = await world()
    const client = await w.ssh(['echo on; sleep 60'])
    await until('output', () => client.stdout().includes('on'))
    await until('the session', async () => (await w.session(client.id)).status === 'active')
    await w.admin.rpc('ssh_sessions.end', { id: client.id })
    expect((await client.done).stderr).toContain('An administrator ended this session.')
    expect(await w.ended(client.id)).toMatchObject({ end_reason: 'ended_by_admin' })

    const second = await w.ssh(['echo on; sleep 2; echo more; sleep 60'])
    await until('output', () => second.stdout().includes('on'))
    await query()`update ssh_recordings set finished_at = now() where session_id = ${second.id}`
    expect((await second.done).stderr).toContain('could not be recorded')
    expect(await w.ended(second.id)).toMatchObject({ end_reason: 'recording_failed' })
  })

  it('carries files with sftp and scp, and records their names and sizes but not their contents', async () => {
    const w = await world()
    const secret = `SECRET-IN-FILE ${randomBytes(200_000).toString('hex')}`
    const file = work.write(`file ${worlds}`, secret)
    const target = `${file}.copy`
    const run = async (program: (options: string[], port: string) => [string, string[]]) => {
      const client = await w.ssh([], { program })
      const { code, stderr } = await client.done
      expect(code, stderr).toBe(0)
      await w.ended(client.id)
      const [recording] = await w.recordings(client.id)
      expect(JSON.stringify(recording)).not.toContain('SECRET')
      expect(recording!.finished).toBe(true)
      return recording!.output
    }
    const copied = () => createHash('sha256').update(readFileSync(target)).digest('hex') === createHash('sha256').update(secret).digest('hex')

    const batch = work.write(`batch-${worlds}`, `put "${file}" "${target}"\nrename "${target}" "${target}2"\nrename "${target}2" "${target}"\nget "${target}" "${file}.back"\nrm "${target}"\n`)
    const sftp = await run((options, port) => ['sftp', [...options, '-P', port, '-b', batch, 'web1@127.0.0.1']])
    expect(sftp).toContain(`uploaded ${target} (${secret.length} bytes)`)
    expect(sftp).toContain(`downloaded ${target} (${secret.length} bytes)`)
    expect(sftp).toContain(`renamed ${target} to ${target}2`)
    expect(sftp).toContain(`deleted ${target}`)
    expect(readFileSync(`${file}.back`, 'utf8') === secret).toBe(true)

    expect(await run((options, port) => ['scp', [...options, '-P', port, file, `web1@127.0.0.1:${target}`]])).toContain(`uploaded ${target}`)
    expect(copied()).toBe(true)
    // The old protocol, both ways. The path has a space, which the shell on the host must not split.
    const escaped = target.replaceAll(' ', '\\ ')
    expect(await run((options, port) => ['scp', ['-O', ...options, '-P', port, file, `web1@127.0.0.1:${escaped}`]])).toMatch(/uploaded file \d+ \(\d+ bytes\)/)
    expect(await run((options, port) => ['scp', ['-O', ...options, '-P', port, `web1@127.0.0.1:${escaped}`, `${file}.back`]])).toMatch(/downloaded file \d+\.copy \(\d+ bytes\)/)
    expect(copied()).toBe(true)
  })

  it('forwards ports where the host group allows it, and records where to', async () => {
    const w = await world()
    await w.admin.rpc('ssh_host_groups.update', { id: w.hostGroup.id, user_extensions: ['permit-pty', 'permit-port-forwarding'] })
    const echo = createServer((socket) => socket.pipe(socket)).listen(0, '127.0.0.1')
    await new Promise((resolve) => echo.once('listening', resolve))
    const target = (echo.address() as { port: number }).port
    const [local, closed] = [await freePort(), await freePort()]
    try {
      const client = await w.ssh([], { args: ['-N', '-L', `127.0.0.1:${local}:127.0.0.1:${target}`, '-L', `127.0.0.1:${local + 1}:127.0.0.1:${closed}`] })
      const talk = (port: number) =>
        new Promise<string>((resolve) => {
          let got = ''
          const socket = connect(port, '127.0.0.1', () => socket.end('PING-THROUGH'))
          socket.on('data', (chunk) => (got += chunk)).on('close', () => resolve(got)).on('error', () => {})
        })
      await until('the forwarded port', async () => (await talk(local)) === 'PING-THROUGH')
      expect(await talk(local + 1)).toBe('')
      client.child.kill()
      await client.done
      await w.ended(client.id)
      const [recording] = await w.recordings(client.id)
      expect(recording).toMatchObject({ finished: true, header: { command: 'port forwarding' } })
      expect(recording!.output).toContain(`forwarding to 127.0.0.1:${target}`)
      expect(recording!.output).toContain(`closed 127.0.0.1:${target}, 12 bytes sent, 12 bytes received`)
      expect(recording!.output).toContain(`forwarding to 127.0.0.1:${closed} failed`)
      expect(recording!.output).not.toContain('PING')
    } finally {
      echo.close()
    }
  })

  it('shows the hosts when none was named, and connects to the chosen one', async () => {
    const w = await world()
    await w.admin.rpc('ssh_hosts.create', { host_group_id: w.hostGroup.id, hostnames: ['aaa.prod.corp'], public_keys: [work.keygen(`aaa-${worlds}`).pub] })
    const args = ['-F', 'none', '-i', work.keyPath(`key-${worlds - 1}`), '-p', await w.gateway.port(), '-tt', '-o', 'IdentitiesOnly=yes', '-o', 'IdentityAgent=none', '-o', 'StrictHostKeyChecking=no', '-o', `UserKnownHostsFile=${join(work.dir, 'known-picker')}`, 'somebody@127.0.0.1']
    // Hosts do not know this one, so the gateway names one they do.
    const client = start('ssh', args, { TERM: 'xterm-ghostty' })
    await until('the list', () => client.stdout().includes('web1.prod.corp') && client.stdout().includes('aaa.prod.corp'))
    // The second host in the list.
    client.child.stdin!.write('j')
    await new Promise((r) => setTimeout(r, 300))
    client.child.stdin!.write('\r')
    const id = await w.answer(client)
    expect(await w.session(id)).toMatchObject({ login: ME, host: { name: 'web1.prod.corp' } })
    await until('the shell', () => shown(client.stdout()).includes('● Recorded') || shown(client.stderr()).includes('● Recorded'))
    client.child.stdin!.write('echo picked-$((40+2)); echo term=$TERM; exit 4\n')
    const { code, stdout } = await client.done
    expect(code).toBe(4)
    expect(stdout.toString()).toContain('picked-42')
    expect(stdout.toString()).toContain('term=xterm-256color')
    await w.ended(id)

    // Ctrl+C while waiting withdraws the request; q leaves the list.
    const second = start('ssh', args, { TERM: 'xterm-256color' })
    await until('the list', () => second.stdout().includes('web1.prod.corp'))
    second.child.stdin!.write('\r')
    const link = await until('the link', () => second.stdout().match(/sessions\/([0-9a-f-]+)\/approve/)?.[1])
    await until('the way to the host', () => second.stdout().includes('Approve in your browser'))
    second.child.stdin!.write('\x03')
    expect((await second.done).code).toBe(130)
    expect((await w.dev.rpc('ssh_session_requests.get', { id: link })).status).toBe(404)
    const third = start('ssh', args, { TERM: 'xterm-256color' })
    await until('the list', () => third.stdout().includes('web1.prod.corp'))
    third.child.stdin!.write('q')
    expect((await third.done).code).toBe(0)
  })

  it('closes its sessions when it stops, and starts again without the setup token', async () => {
    const w = await world()
    const client = await w.ssh(['echo on; sleep 60'])
    await until('output', () => client.stdout().includes('on'))
    const fingerprint = w.gateway.stderr().match(/host_key=(\S+)/)![1]
    w.gateway.child.kill('SIGTERM')
    expect((await client.done).stderr).toContain('The gateway is restarting.')
    expect((await w.gateway.done).code).toBe(0)
    expect(await w.session(client.id)).toMatchObject({ status: 'ended', end_reason: 'gateway_stopped' })
    expect((await w.recordings(client.id))[0]).toMatchObject({ finished: true })

    // A wrong token must not harm a gateway that works.
    const wrong = w.run('cfgs_wrong')
    expect(await wrong.done).toMatchObject({ code: 1, stderr: expect.stringContaining('The setup token is not valid') })
    const again = w.run('')
    const next = await w.ssh(['echo back'], { port: await again.port() })
    expect((await next.done).stdout.toString()).toBe('back\n')
    expect(again.stderr().match(/host_key=(\S+)/)![1]).toBe(fingerprint)
  })
})
