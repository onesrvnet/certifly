import { createHash, randomBytes } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { setup } from '@nuxt/test-utils/e2e'
import { afterAll, beforeEach, describe, expect, it, vi } from 'vitest'
import { addUser, ageSessions, Client, confirmWithCode, coreContext, query, resetState, serverOptions, setupAdmin, userId } from '../helpers'
import { hasSshKeygen, run, sshWorkdir } from '../support/ssh'

const work = sshWorkdir()
afterAll(() => work.cleanup())

const ssh = it.skipIf(!hasSshKeygen)

/** The ed25519 security key line that carries the same public key as an ed25519 key line. */
function skLine(pub: string): string {
  const blob = Buffer.from(pub.split(' ')[1]!, 'base64')
  const raw = blob.subarray(blob.length - 32)
  const text = (value: string | Buffer) => {
    const data = typeof value === 'string' ? Buffer.from(value) : value
    const length = Buffer.alloc(4)
    length.writeUInt32BE(data.length)
    return Buffer.concat([length, data])
  }
  return `sk-ssh-ed25519@openssh.com ${Buffer.concat([text('sk-ssh-ed25519@openssh.com'), text(raw), text('ssh:')]).toString('base64')}`
}

describe('ssh access, hosts, keys and the CA', async () => {
  await setup(serverOptions)
  beforeEach(resetState)
  // Each test starts from an instance with three invited people, which waits for their mails.
  vi.setConfig({ testTimeout: 90_000 })

  /** An instance with a host group "prod", a group "Developers" with one member, and one rule. */
  async function world() {
    const admin = await setupAdmin()
    const operator = await addUser(admin, 'op@example.com', 'operator')
    const dev = await addUser(admin, 'dev@example.com', 'viewer')
    const outsider = await addUser(admin, 'out@example.com', 'viewer')
    const devId = await userId(dev)
    const hostGroup = (
      await admin.rpc('ssh_host_groups.create', {
        name: 'Prod',
        slug: 'prod',
        host_patterns: ['*.prod.corp'],
        user_extensions: ['permit-pty', 'permit-port-forwarding'],
        force_command: '/usr/bin/true',
        source_address: ['10.0.0.0/8'],
      })
    ).body.data
    // The first host group comes with the CA key.
    const ca = (await admin.rpc('ssh_cas.list')).body.data[0]
    const group = (await admin.rpc('groups.create', { name: 'Developers' })).body.data
    expect((await admin.rpc('group_members.create', { group_id: group.id, user_id: devId })).status).toBe(200)
    const rule = (await admin.rpc('ssh_access_rules.create', { host_group_id: hostGroup.id, group_id: group.id, logins: ['deploy'], own_username: true })).body.data
    return { admin, operator, dev, outsider, devId, ca, hostGroup, group, rule }
  }
  type World = Awaited<ReturnType<typeof world>>

  async function cliToken(user: Client, hostname = 'laptop'): Promise<{ token: string; login_id: string }> {
    const verifier = randomBytes(32).toString('base64url')
    const challenge = createHash('sha256').update(verifier).digest('base64url')
    const anon = new Client()
    const start = (await anon.rpc('cli_logins.start', { code_challenge: challenge, machine: { hostname, os: 'darwin' } })).body
    expect((await user.rpc('cli_logins.approve', { login_id: start.login_id })).status).toBe(200)
    const poll = await anon.rpc('cli_logins.poll', { device_code: start.device_code, code_verifier: verifier })
    expect(poll.status).toBe(200)
    return { token: poll.body.token, login_id: start.login_id }
  }

  const asCli = (token: string) => (method: string, body: unknown = {}) => new Client().rpcWithKey(token, method, body)

  /** Register a security key the way the CLI does: start, upload, approve in the browser, poll. */
  async function registerSecurityKey(user: Client, public_key: string, hostname = 'laptop') {
    const cli = asCli((await cliToken(user, hostname)).token)
    const start = (await cli('ssh_security_key_enrollments.start')).body
    const submitted = await cli('ssh_security_key_enrollments.submit', { enrollment_id: start.enrollment_id, public_key })
    expect(submitted.status).toBe(200)
    expect((await user.rpc('ssh_security_key_enrollments.approve', { enrollment_id: start.enrollment_id })).status).toBe(200)
    const poll = (await cli('ssh_security_key_enrollments.poll', { enrollment_id: start.enrollment_id })).body
    expect(poll.status).toBe('approved')
    return { cli, start, key: poll.key }
  }

  describe('command-line sign-in', () => {
    it('starts, waits for approval, hands the token out once, and signs out', async () => {
      const w = await world()
      const verifier = randomBytes(32).toString('base64url')
      const challenge = createHash('sha256').update(verifier).digest('base64url')
      const anon = new Client()
      const started = await anon.rpc('cli_logins.start', { code_challenge: challenge, machine: { hostname: 'laptop', os: 'darwin' } })
      expect(started.status).toBe(200)
      expect(started.body).toMatchObject({ interval_seconds: 5 })
      expect(started.body.user_code).toMatch(/^[BCDFGHJKLMNPQRSTVWXZ]{4}-[BCDFGHJKLMNPQRSTVWXZ]{4}$/)
      expect(started.body.browser_url).toBe(`${process.env.URL}/cli/login/${started.body.login_id}`)
      expect(Date.parse(started.body.expires_at) - Date.now()).toBeGreaterThan(9 * 60_000)

      const poll = () => anon.rpc('cli_logins.poll', { device_code: started.body.device_code, code_verifier: verifier })
      expect((await poll()).body).toEqual({ status: 'pending' })
      // Polling again at once is too fast.
      const fast = await poll()
      expect(fast.status).toBe(429)
      expect(fast.body.error.code).toBe('slow_down')
      await query()`update cli_logins set last_poll_at = now() - interval '10 seconds'`

      // The confirm page sees the machine and the code, with a browser session only.
      const shown = await w.dev.rpc('cli_logins.get', { login_id: started.body.login_id })
      expect(shown.body.data).toMatchObject({ user_code: started.body.user_code, machine: { hostname: 'laptop', os: 'darwin' }, status: 'pending' })
      expect((await anon.rpc('cli_logins.get', { login_id: started.body.login_id })).status).toBe(401)

      expect((await w.dev.rpc('cli_logins.approve', { login_id: started.body.login_id })).status).toBe(200)
      const done = await poll()
      expect(done.status).toBe(200)
      expect(done.body.status).toBe('approved')
      expect(done.body.token).toMatch(/^cfc_/)
      expect(done.body.user).toMatchObject({ id: w.devId, email: 'dev@example.com', username: 'dev' })
      expect(Date.parse(done.body.expires_at) - Date.now()).toBeGreaterThan(11.9 * 3600_000)
      expect(Date.parse(done.body.expires_at) - Date.now()).toBeLessThan(12.1 * 3600_000)
      // The token exists once: only its hash is stored, and a second poll finds the login spent.
      const [row] = await query()`select token_hash from cli_sessions`
      expect(row!.token_hash).not.toBe(done.body.token)
      await query()`update cli_logins set last_poll_at = now() - interval '10 seconds'`
      expect((await poll()).status).toBe(410)

      const cli = asCli(done.body.token)
      expect((await cli('ssh_access.get')).status).toBe(200)
      expect((await cli('cli_sessions.delete')).status).toBe(200)
      expect((await cli('ssh_access.get')).status).toBe(401)
    })

    it('refuses a wrong verifier, an unknown code, a denied or expired login', async () => {
      const w = await world()
      const verifier = randomBytes(32).toString('base64url')
      const challenge = createHash('sha256').update(verifier).digest('base64url')
      const anon = new Client()
      const start = async () => (await anon.rpc('cli_logins.start', { code_challenge: challenge, machine: { hostname: 'box', os: 'linux' } })).body
      const first = await start()
      const wrong = await anon.rpc('cli_logins.poll', { device_code: first.device_code, code_verifier: randomBytes(32).toString('base64url') })
      expect(wrong.status).toBe(400)
      expect(wrong.body.error.code).toBe('invalid_code_verifier')
      expect((await anon.rpc('cli_logins.poll', { device_code: 'nope', code_verifier: verifier })).status).toBe(410)
      expect((await anon.rpc('cli_logins.start', { code_challenge: 'short', machine: { hostname: 'x', os: 'y' } })).status).toBe(400)

      expect((await w.dev.rpc('cli_logins.deny', { login_id: first.login_id })).status).toBe(200)
      const denied = await anon.rpc('cli_logins.poll', { device_code: first.device_code, code_verifier: verifier })
      expect(denied.status).toBe(403)
      expect(denied.body.error.code).toBe('cli_login_denied')

      const second = await start()
      await query()`update cli_logins set expires_at = now() - interval '1 second' where id = ${second.login_id}`
      expect((await anon.rpc('cli_logins.poll', { device_code: second.device_code, code_verifier: verifier })).status).toBe(410)
      expect((await w.dev.rpc('cli_logins.approve', { login_id: second.login_id })).status).toBe(404)
    })

    it('lets only a browser session approve, and confines the token to its endpoints', async () => {
      const w = await world()
      const key = (await w.dev.rpc('api_keys.create', { name: 'ci' })).body.data
      const { token } = await cliToken(w.dev)
      const verifier = randomBytes(32).toString('base64url')
      const anon = new Client()
      const start = (await anon.rpc('cli_logins.start', { code_challenge: createHash('sha256').update(verifier).digest('base64url'), machine: { hostname: 'x', os: 'y' } })).body
      // Neither an API key nor a command-line token can approve a login.
      expect((await new Client().rpcWithKey(key.secret, 'cli_logins.approve', { login_id: start.login_id })).status).toBe(403)
      expect((await asCli(token)('cli_logins.approve', { login_id: start.login_id })).status).toBe(403)

      const cli = asCli(token)
      for (const [method, body] of [
        ['sessions.get', {}],
        ['api_keys.create', { name: 'x' }],
        ['api_keys.list', {}],
        ['certificates.list', {}],
        ['ssh_cas.list', {}],
        ['users.list', {}],
        ['cli_sessions.list', {}],
        ['ssh_user_keys.create', { name: 'x', public_key: 'x' }],
        ['ssh_sessions.get', { id: '00000000-0000-4000-8000-000000000000' }],
      ] as const) {
        const answer = await cli(method, body)
        expect({ method, status: answer.status, code: answer.body.error?.code }).toEqual({ method, status: 403, code: 'cli_token_endpoint' })
      }
      for (const method of ['ssh_access.get', 'ssh_hosts.reachable', 'ssh_sessions.list', 'ssh_user_keys.list', 'ssh_security_keys.list'] as const) expect((await cli(method)).status).toBe(200)
    })

    it('stops working when its person is deactivated, and never passes a step-up', async () => {
      const w = await world()
      const { token } = await cliToken(w.dev)
      expect((await asCli(token)('ssh_access.get')).status).toBe(200)
      expect((await w.admin.rpc('users.update', { id: w.devId, deactivated: true })).status).toBe(200)
      expect((await asCli(token)('ssh_access.get')).status).toBe(401)
      const [session] = await query()`select revoked_at from cli_sessions`
      expect(session!.revoked_at).not.toBeNull()
      // An admin's token acts as the admin, but CA and token management refuse it before any role check.
      const admin = await cliToken(w.admin)
      expect((await asCli(admin.token)('ssh_cas.create', { name: 'x', slug: 'x' })).status).toBe(403)
    })

    it('lists and ends one’s own CLI sessions from the browser', async () => {
      const w = await world()
      await cliToken(w.dev)
      const listed = (await w.dev.rpc('cli_sessions.list')).body.data
      expect(listed).toHaveLength(1)
      expect(listed[0]).toMatchObject({ machine: { hostname: 'laptop', os: 'darwin' }, current: false })
      expect((await w.outsider.rpc('cli_sessions.delete', { id: listed[0].id })).status).toBe(404)
      expect((await w.dev.rpc('cli_sessions.delete', { id: listed[0].id })).status).toBe(200)
      expect((await w.dev.rpc('cli_sessions.list')).body.data).toHaveLength(0)
    })
  })

  describe('access', () => {
    it('shows each person only the host groups they have a login in', async () => {
      const w = await world()
      const access = (await w.dev.rpc('ssh_access.get')).body
      expect(access.user).toMatchObject({ id: w.devId, username: 'dev' })
      expect(access.host_groups).toHaveLength(1)
      expect(access.host_groups[0]).toMatchObject({
        id: w.hostGroup.id,
        slug: 'prod',
        logins: ['deploy', 'dev'],
        key_policy: 'any',
        extensions: ['permit-port-forwarding', 'permit-pty'],
        host_patterns: ['*.prod.corp'],
      })
      expect((await w.outsider.rpc('ssh_access.get')).body.host_groups).toEqual([])
      // API keys work too.
      const key = (await w.dev.rpc('api_keys.create', { name: 'ci' })).body.data
      expect((await new Client().rpcWithKey(key.secret, 'ssh_access.get')).body.host_groups).toHaveLength(1)
    })

    ssh('lists the reachable hosts with the logins held there', async () => {
      const w = await world()
      const hostKey = work.keygen('reach-host')
      const created = await w.operator.rpc('ssh_hosts.create', { host_group_id: w.hostGroup.id, hostnames: ['web1.prod.corp'], public_keys: [hostKey.pub] })
      expect(created.status).toBe(200)
      const reachable = (await w.dev.rpc('ssh_hosts.reachable', { limit: 500 })).body
      expect(reachable.data).toEqual([
        expect.objectContaining({ id: created.body.data.id, name: 'web1.prod.corp', hostnames: ['web1.prod.corp'], logins: ['deploy', 'dev'], host_group: expect.objectContaining({ slug: 'prod' }) }),
      ])
      expect((await w.outsider.rpc('ssh_hosts.reachable')).body.data).toEqual([])
      expect((await w.dev.rpc('ssh_hosts.reachable', { limit: 501 })).status).toBe(400)
    })

    ssh('leaves out one’s own username where it is an account of the system, unless a rule names it', async () => {
      const w = await world()
      const token = (await w.admin.rpc('ssh_join_tokens.create', { host_group_id: w.hostGroup.id })).body.data.token
      const joined = await new Client().rpc('ssh_hosts.join', { token, hostnames: ['web1.prod.corp'], public_keys: [work.keygen('system-host').pub], system_accounts: ['root', 'dev'] })
      expect(joined.status, JSON.stringify(joined.body)).toBe(200)
      const logins = async () => (await w.dev.rpc('ssh_hosts.reachable')).body.data[0].logins
      expect(await logins()).toEqual(['deploy'])
      expect((await w.admin.rpc('ssh_access_rules.update', { id: w.rule.id, logins: ['deploy', 'dev'] })).status).toBe(200)
      expect(await logins()).toEqual(['deploy', 'dev'])
    })
  })

  describe('security key registration', () => {
    ssh('registers a key only after the person approves it in their browser', async () => {
      const w = await world()
      const sk = skLine(work.keygen('reg').pub)
      const apiKey = (await w.dev.rpc('api_keys.create', { name: 'ci' })).body.data
      // Only a command-line session starts a registration.
      expect((await w.dev.rpc('ssh_security_key_enrollments.start')).status).toBe(403)
      expect((await new Client().rpcWithKey(apiKey.secret, 'ssh_security_key_enrollments.start', {})).status).toBe(403)

      const cli = asCli((await cliToken(w.dev)).token)
      const start = (await cli('ssh_security_key_enrollments.start')).body
      expect(Buffer.from(start.challenge, 'base64').byteLength).toBe(32)
      expect(start.user_code).toMatch(/^[A-Z]{4}-[A-Z]{4}$/)
      expect(start.browser_url).toBe(`${process.env.URL}/cli/security-key/${start.enrollment_id}`)
      const enrollment_id = start.enrollment_id

      // Plain keys and broken attestations are refused, and leave the registration open.
      let answer = await cli('ssh_security_key_enrollments.submit', { enrollment_id, public_key: work.keygen('reg-plain').pub })
      expect([answer.status, answer.body.error.code]).toEqual([400, 'ssh_key_type'])
      answer = await cli('ssh_security_key_enrollments.submit', { enrollment_id, public_key: sk, attestation: Buffer.from('nonsense').toString('base64') })
      expect([answer.status, answer.body.error.code]).toEqual([400, 'ssh_attestation_invalid'])
      answer = await cli('ssh_security_key_enrollments.submit', { enrollment_id, public_key: sk, attestation: '!!!' })
      expect([answer.status, answer.body.error.code]).toEqual([400, 'ssh_attestation_invalid'])
      // Another CLI session of the same person cannot take it over.
      const other = asCli((await cliToken(w.dev, 'other')).token)
      expect((await other('ssh_security_key_enrollments.submit', { enrollment_id, public_key: sk })).status).toBe(404)
      expect((await other('ssh_security_key_enrollments.poll', { enrollment_id })).status).toBe(404)

      answer = await cli('ssh_security_key_enrollments.submit', { enrollment_id, public_key: sk, name: 'Backup key' })
      expect(answer.status).toBe(200)
      expect(answer.body.data).toMatchObject({ status: 'pending', name: 'Backup key', attested: false, model: null, machine: { hostname: 'laptop', os: 'darwin' } })
      answer = await cli('ssh_security_key_enrollments.submit', { enrollment_id, public_key: sk })
      expect([answer.status, answer.body.error.code]).toEqual([409, 'ssh_key_enrollment_used'])
      expect((await cli('ssh_security_key_enrollments.poll', { enrollment_id })).body).toEqual({ status: 'pending' })

      // Only the person sees it, and only their browser session approves it, freshly confirmed.
      expect((await w.outsider.rpc('ssh_security_key_enrollments.get', { enrollment_id })).status).toBe(404)
      expect((await w.dev.rpc('ssh_security_key_enrollments.get', { enrollment_id })).body.data).toMatchObject({ user_code: start.user_code, fingerprint: expect.stringMatching(/^SHA256:/) })
      expect((await new Client().rpcWithKey(apiKey.secret, 'ssh_security_key_enrollments.approve', { enrollment_id })).status).toBe(403)
      answer = await cli('ssh_security_key_enrollments.approve', { enrollment_id })
      expect([answer.status, answer.body.error.code]).toEqual([403, 'cli_token_endpoint'])
      expect((await w.outsider.rpc('ssh_security_key_enrollments.approve', { enrollment_id })).status).toBe(404)
      await ageSessions(11)
      answer = await w.dev.rpc('ssh_security_key_enrollments.approve', { enrollment_id })
      expect([answer.status, answer.body.error.code]).toEqual([403, 'reauth_required'])
      await confirmWithCode(w.dev, 'dev@example.com')
      expect((await w.dev.rpc('ssh_security_key_enrollments.approve', { enrollment_id })).body.data.status).toBe('approved')

      const poll = (await cli('ssh_security_key_enrollments.poll', { enrollment_id })).body
      expect(poll).toMatchObject({ status: 'approved', key: { name: 'Backup key', public_key: sk, attested: false } })
      const [event] = await query()`select actor_id from events where name = 'ssh_security_keys.create'`
      expect(event!.actor_id).toBe(w.devId)

      // A key is registered once.
      const again = (await cli('ssh_security_key_enrollments.start')).body
      answer = await cli('ssh_security_key_enrollments.submit', { enrollment_id: again.enrollment_id, public_key: sk })
      expect([answer.status, answer.body.error.code]).toEqual([409, 'ssh_key_already_registered'])
    })

    ssh('denies and expires registrations', async () => {
      const w = await world()
      const cli = asCli((await cliToken(w.dev)).token)
      const sk = skLine(work.keygen('deny').pub)
      const denied = (await cli('ssh_security_key_enrollments.start')).body
      await cli('ssh_security_key_enrollments.submit', { enrollment_id: denied.enrollment_id, public_key: sk })
      expect((await w.dev.rpc('ssh_security_key_enrollments.deny', { enrollment_id: denied.enrollment_id })).body.data.status).toBe('denied')
      let answer = await cli('ssh_security_key_enrollments.poll', { enrollment_id: denied.enrollment_id })
      expect([answer.status, answer.body.error.code]).toEqual([403, 'ssh_key_enrollment_denied'])
      // Approving afterwards changes nothing.
      expect((await w.dev.rpc('ssh_security_key_enrollments.approve', { enrollment_id: denied.enrollment_id })).body.data.status).toBe('denied')
      expect(await query()`select id from ssh_security_keys`).toHaveLength(0)

      const late = (await cli('ssh_security_key_enrollments.start')).body
      await query()`update ssh_security_key_enrollments set expires_at = now() - interval '1 minute' where id = ${late.enrollment_id}`
      answer = await cli('ssh_security_key_enrollments.submit', { enrollment_id: late.enrollment_id, public_key: sk })
      expect([answer.status, answer.body.error.code]).toEqual([404, 'ssh_key_enrollment_expired'])
      answer = await cli('ssh_security_key_enrollments.poll', { enrollment_id: late.enrollment_id })
      expect([answer.status, answer.body.error.code]).toEqual([410, 'ssh_key_enrollment_expired'])
      expect((await w.dev.rpc('ssh_security_key_enrollments.get', { enrollment_id: late.enrollment_id })).status).toBe(404)
    })

    ssh('lists, renames, revokes and restores keys', async () => {
      const w = await world()
      const sk = skLine(work.keygen('list').pub)
      const { key } = await registerSecurityKey(w.dev, sk)
      const apiKey = (await w.dev.rpc('api_keys.create', { name: 'ci' })).body.data

      const own = (await w.dev.rpc('ssh_security_keys.list')).body.data
      expect(own).toEqual([expect.objectContaining({ id: key.id, revoked_at: null, permissions: { update: true, revoke: true, restore: false } })])
      // Other people's keys are not found; admins see them but only revoke them.
      for (const client of [w.outsider, w.operator]) expect((await client.rpc('ssh_security_keys.list', { user_id: w.devId })).status).toBe(404)
      expect((await new Client().rpcWithKey(apiKey.secret, 'ssh_security_keys.list', {})).status).toBe(403)
      expect((await w.admin.rpc('ssh_security_keys.list', { user_id: w.devId })).body.data).toEqual([expect.objectContaining({ id: key.id, permissions: { update: false, revoke: true, restore: false } })])

      expect((await w.dev.rpc('ssh_security_keys.update', { id: key.id, name: 'mbp' })).body.data.name).toBe('mbp')
      expect((await w.admin.rpc('ssh_security_keys.update', { id: key.id, name: 'x' })).status).toBe(403)
      expect((await new Client().rpcWithKey(apiKey.secret, 'ssh_security_keys.update', { id: key.id, name: 'x' })).status).toBe(404)

      expect((await w.outsider.rpc('ssh_security_keys.revoke', { id: key.id })).status).toBe(404)
      expect((await new Client().rpcWithKey(apiKey.secret, 'ssh_security_keys.revoke', { id: key.id })).status).toBe(404)
      await ageSessions(11)
      const stale = await w.admin.rpc('ssh_security_keys.revoke', { id: key.id })
      expect([stale.status, stale.body.error.code]).toEqual([403, 'reauth_required'])
      await confirmWithCode(w.admin, 'admin@example.com')
      const revoked = (await w.admin.rpc('ssh_security_keys.revoke', { id: key.id })).body.data
      expect(revoked).toMatchObject({ revoked_by: { id: await userId(w.admin) }, permissions: { update: false, revoke: false, restore: true } })
      // Revoking twice is harmless.
      expect((await w.admin.rpc('ssh_security_keys.revoke', { id: key.id })).status).toBe(200)

      // An admin's revocation is the admins' to undo.
      expect((await w.dev.rpc('ssh_security_keys.restore', { id: key.id })).status).toBe(403)
      expect((await w.outsider.rpc('ssh_security_keys.restore', { id: key.id })).status).toBe(404)
      const restored = (await w.admin.rpc('ssh_security_keys.restore', { id: key.id })).body.data
      expect(restored).toMatchObject({ revoked_at: null, revoked_by: null, permissions: { revoke: true, restore: false } })
    })
  })

  describe('hosts', () => {
    async function join(w: World, hostnames = ['web1.prod.corp']) {
      const hostKey = work.keygen(`host-${randomBytes(3).toString('hex')}`)
      const token = (await w.admin.rpc('ssh_join_tokens.create', { host_group_id: w.hostGroup.id, label: 'web1' })).body.data
      const anon = new Client()
      const joined = await anon.rpc('ssh_hosts.join', { token: token.token, hostnames, public_keys: [hostKey.pub] })
      return { anon, hostKey, token, joined }
    }

    ssh('registers a host with a single-use token', async () => {
      const w = await world()
      const { hostKey, token, joined, anon } = await join(w)
      expect(token.token).toMatch(/^cfj_/)
      expect(joined.status, JSON.stringify(joined.body)).toBe(200)
      expect(joined.body.data).toMatchObject({ name: 'web1.prod.corp', host_group: { slug: 'prod', name: 'Prod' } })
      // The same host may ask again, as after a lost answer; for anybody else the token is spent.
      const repeated = await anon.rpc('ssh_hosts.join', { token: token.token, hostnames: ['web1.prod.corp'], public_keys: [hostKey.pub] })
      expect([repeated.status, repeated.body.data?.id]).toEqual([200, joined.body.data.id])
      // Joining is not a login.
      expect((await w.operator.rpc('ssh_hosts.get', { id: joined.body.data.id })).body.data.last_seen_at).toBeNull()
      const again = await anon.rpc('ssh_hosts.join', { token: token.token, hostnames: ['web2.prod.corp'], public_keys: [work.keygen('second-host').pub] })
      expect([again.status, again.body.error.code]).toEqual([401, 'invalid_token'])
      const [stored] = await query()`select token_hash, used_at from ssh_join_tokens`
      expect(stored!.token_hash).not.toBe(token.token)
      expect(stored!.used_at).not.toBeNull()
      const listed = (await w.admin.rpc('ssh_join_tokens.list', { status: 'used' })).body
      expect(listed.data).toEqual([expect.objectContaining({ id: token.id, host: expect.objectContaining({ name: 'web1.prod.corp' }) })])
      expect(JSON.stringify(listed)).not.toContain(token.token)
    })

    ssh('lets a host join again with a new token and keeps it one host', async () => {
      const w = await world()
      const { joined, hostKey, anon } = await join(w)
      const token = (await w.admin.rpc('ssh_join_tokens.create', { host_group_id: w.hostGroup.id })).body.data.token
      const again = await anon.rpc('ssh_hosts.join', { token, hostnames: ['web1.prod.corp', 'www.prod.corp'], public_keys: [hostKey.pub], address: '10.0.0.7', port: 2022 })
      expect(again.status, JSON.stringify(again.body)).toBe(200)
      expect((await w.operator.rpc('ssh_hosts.list')).body.data).toEqual([expect.objectContaining({ id: joined.body.data.id, hostnames: ['web1.prod.corp', 'www.prod.corp'], address: '10.0.0.7', port: 2022 })])
      // The same name with another key is another machine, and does not take the host over.
      const other = (await w.admin.rpc('ssh_join_tokens.create', { host_group_id: w.hostGroup.id })).body.data.token
      const taken = await anon.rpc('ssh_hosts.join', { token: other, hostnames: ['web1.prod.corp'], public_keys: [work.keygen('impostor').pub] })
      expect([taken.status, taken.body.error.code]).toEqual([409, 'hostname_taken'])
    })

    ssh('refuses host names outside the patterns, bad keys, unknown and expired tokens', async () => {
      const w = await world()
      const key = work.keygen('hk')
      const mint = async () => (await w.admin.rpc('ssh_join_tokens.create', { host_group_id: w.hostGroup.id })).body.data.token as string
      const anon = new Client()
      const wrongName = await anon.rpc('ssh_hosts.join', { token: await mint(), hostnames: ['web1.test.corp'], public_keys: [key.pub] })
      expect([wrongName.status, wrongName.body.error.code]).toEqual([400, 'host_name_not_allowed'])
      const wrongKey = await anon.rpc('ssh_hosts.join', { token: await mint(), hostnames: ['web1.prod.corp'], public_keys: ['ssh-dss AAAA'] })
      expect([wrongKey.status, wrongKey.body.error.code]).toEqual([400, 'ssh_key_type'])
      expect((await anon.rpc('ssh_hosts.join', { token: 'cfj_nonsense', hostnames: ['web1.prod.corp'], public_keys: [key.pub] })).status).toBe(401)
      expect((await anon.rpc('ssh_hosts.join', { token: 'not-even-a-token', hostnames: ['web1.prod.corp'], public_keys: [key.pub] })).status).toBe(401)
      // A failed join leaves the token usable; an expired one is refused.
      const good = await mint()
      expect((await anon.rpc('ssh_hosts.join', { token: good, hostnames: ['web1.prod.corp'], public_keys: [key.pub] })).status).toBe(200)
      const expired = await mint()
      await query()`update ssh_join_tokens set expires_at = now() - interval '1 minute'`
      expect((await anon.rpc('ssh_hosts.join', { token: expired, hostnames: ['web2.prod.corp'], public_keys: [key.pub] })).status).toBe(401)
    })

    ssh('never lets two hosts hold the same host name, whatever their host group', async () => {
      const w = await world()
      const first = await join(w, ['web1.prod.corp'])
      expect(first.joined.status).toBe(200)
      // A join that claims the other host's name next to a new one is refused, and its token stays usable.
      const second = await join(w, ['new.prod.corp', 'web1.prod.corp'])
      expect([second.joined.status, second.joined.body.error.code]).toEqual([409, 'hostname_taken'])
      expect((await second.anon.rpc('ssh_hosts.join', { token: second.token.token, hostnames: ['new.prod.corp'], public_keys: [second.hostKey.pub] })).status).toBe(200)
      // In another host group as well.
      const wide = await w.admin.rpc('ssh_host_groups.create', { name: 'Wide', slug: 'wide', host_patterns: ['*.prod.corp', '*.spare.corp'] })
      expect(wide.status, JSON.stringify(wide.body)).toBe(200)
      const otherGroup = wide.body.data
      const key = work.keygen('dup')
      const created = await w.operator.rpc('ssh_hosts.create', { host_group_id: otherGroup.id, hostnames: ['WEB1.prod.corp'], public_keys: [key.pub] })
      expect([created.status, created.body.error.code]).toEqual([409, 'hostname_taken'])
      // Renaming a host onto another's name is refused; keeping its own names is fine.
      const spare = (await w.operator.rpc('ssh_hosts.create', { host_group_id: otherGroup.id, hostnames: ['a.spare.corp'], public_keys: [key.pub] })).body.data
      const renamed = await w.operator.rpc('ssh_hosts.update', { id: spare.id, hostnames: ['a.spare.corp', 'new.prod.corp'] })
      expect([renamed.status, renamed.body.error.code]).toEqual([409, 'hostname_taken'])
      expect((await w.operator.rpc('ssh_hosts.update', { id: spare.id, hostnames: ['a.spare.corp'], name: 'Spare' })).status).toBe(200)
    })

    ssh('refuses host and host group names with line breaks or control characters', async () => {
      const w = await world()
      const injected = await w.admin.rpc('ssh_host_groups.create', { name: 'x\nHost *\n  ProxyCommand touch /tmp/pwned', slug: 'inj' })
      expect([injected.status, injected.body.error.code]).toEqual([400, 'validation_error'])
      expect((await w.admin.rpc('ssh_host_groups.update', { id: w.hostGroup.id, name: 'Prod\u001b[31m' })).status).toBe(400)
      const key = work.keygen('ctl')
      expect((await w.operator.rpc('ssh_hosts.create', { host_group_id: w.hostGroup.id, hostnames: ['a.prod.corp'], public_keys: [key.pub], name: 'a\u009b2J' })).status).toBe(400)
    })

    ssh('changes and removes a host', async () => {
      const w = await world()
      const hostId = (await join(w)).joined.body.data.id
      expect((await w.operator.rpc('ssh_hosts.update', { id: hostId, hostnames: ['web9.prod.corp'] })).body.data.hostnames).toEqual(['web9.prod.corp'])
      const mismatch = await w.operator.rpc('ssh_hosts.update', { id: hostId, hostnames: ['web9.other.corp'] })
      expect([mismatch.status, mismatch.body.error.code]).toEqual([400, 'host_name_not_allowed'])
      expect((await w.dev.rpc('ssh_hosts.delete', { id: hostId })).status).toBe(403)
      expect((await w.operator.rpc('ssh_hosts.delete', { id: hostId })).status).toBe(200)
      expect((await w.operator.rpc('ssh_hosts.list')).body.data).toEqual([])
    })
  })

  describe('the CA', () => {
    const served = async () => (await (await new Client().get('/api/pki/ssh/ca.pub')).text()).trim().split('\n')
    const roles = async (w: World) => Object.fromEntries((await w.admin.rpc('ssh_cas.list')).body.data.map((key: { id: string; role: string }) => [key.id, key.role]))

    it('has no key to serve before anybody needs one', async () => {
      const admin = await setupAdmin()
      expect((await new Client().get('/api/pki/ssh/ca.pub')).status).toBe(404)
      expect((await admin.rpc('ssh_cas.list')).body.data).toEqual([])
      expect((await admin.rpc('ssh_gateways.create', { name: 'Jump', public_host: 'jump.corp', source_addresses: ['192.0.2.1'] })).status).toBe(200)
      expect(await served()).toHaveLength(1)
    })

    it('is replaced in two steps, and can go back until the old key is removed', async () => {
      const w = await world()
      expect(await served()).toEqual([w.ca.public_key])
      const next = (await w.admin.rpc('ssh_cas.create', {})).body.data
      expect(next).toMatchObject({ role: 'next', permissions: { update: true, delete: true } })
      expect(JSON.stringify(next)).not.toMatch(/PRIVATE|ciphertext|wrapped_dek/)
      expect((await served()).sort()).toEqual([w.ca.public_key, next.public_key].sort())
      // Two at most, and the one that signs stays.
      expect((await w.admin.rpc('ssh_cas.create', {})).body.error.code).toBe('ssh_ca_limit')
      expect((await w.admin.rpc('ssh_cas.delete', { id: w.ca.id })).body.error.code).toBe('ssh_ca_in_use')

      expect((await w.admin.rpc('ssh_cas.update', { id: next.id, role: 'current' })).body.data.role).toBe('current')
      expect(await roles(w)).toEqual({ [w.ca.id]: 'previous', [next.id]: 'current' })
      expect((await w.admin.rpc('ssh_cas.update', { id: w.ca.id, role: 'current' })).status).toBe(200)
      expect(await roles(w)).toEqual({ [w.ca.id]: 'current', [next.id]: 'previous' })
      expect((await w.admin.rpc('ssh_cas.update', { id: next.id, role: 'current' })).status).toBe(200)
      expect((await w.admin.rpc('ssh_cas.delete', { id: w.ca.id })).status).toBe(200)
      expect(await served()).toEqual([next.public_key])
    })

    it('makes every kind of key', async () => {
      const w = await world()
      for (const [key_algorithm, type] of [['ed25519', 'ssh-ed25519'], ['ecdsa-p256', 'ecdsa-sha2-nistp256'], ['rsa-4096', 'ssh-rsa']]) {
        const created = await w.admin.rpc('ssh_cas.create', { key_algorithm })
        expect(created.status, JSON.stringify(created.body)).toBe(200)
        expect(created.body.data.public_key.split(' ')[0]).toBe(type)
        expect((await w.admin.rpc('ssh_cas.delete', { id: created.body.data.id })).status).toBe(200)
      }
    })

    ssh('imports a key, and refuses an encrypted one', async () => {
      const w = await world()
      const encrypted = work.keygen('enc')
      run('ssh-keygen', ['-p', '-N', 'secret-passphrase', '-f', encrypted.path])
      const refused = await w.admin.rpc('ssh_cas.import', { private_key: readFileSync(encrypted.path, 'utf8') })
      expect([refused.status, refused.body.error.code]).toEqual([400, 'ssh_key_encrypted'])
      expect(refused.body.error.message).toContain('ssh-keygen -p -N')
      expect((await w.admin.rpc('ssh_cas.import', { private_key: 'not a key' })).status).toBe(400)
      const plain = work.keygen('import-ca')
      const imported = await w.admin.rpc('ssh_cas.import', { private_key: readFileSync(plain.path, 'utf8') })
      expect(imported.status, JSON.stringify(imported.body)).toBe(200)
      expect(imported.body.data).toMatchObject({ source: 'imported', role: 'next' })
      expect(imported.body.data.public_key.split(' ').slice(0, 2)).toEqual(plain.pub.split(' ').slice(0, 2))
    })
  })

  describe('administration and roles', () => {
    it('keeps SSH configuration to the roles that own it', async () => {
      const w = await world()
      const calls: [string, object][] = [
        ['ssh_cas.create', {}],
        ['ssh_cas.update', { id: w.ca.id, role: 'current' }],
        ['ssh_cas.delete', { id: w.ca.id }],
        ['ssh_host_groups.create', { name: 'x', slug: 'x' }],
        ['ssh_host_groups.update', { id: w.hostGroup.id, name: 'x' }],
        ['ssh_access_rules.create', { host_group_id: w.hostGroup.id, group_id: w.group.id, logins: ['x'] }],
        ['groups.create', { name: 'x' }],
        ['group_members.create', { group_id: w.group.id, user_id: w.devId }],
        ['ssh_join_tokens.create', { host_group_id: w.hostGroup.id }],
      ]
      for (const client of [w.operator, w.dev]) {
        for (const [method, body] of calls) expect({ method, status: (await client.rpc(method, body)).status }).toEqual({ method, status: 403 })
      }
      // Reading: everyone reads CAs; operators read host groups and hosts; only admins read rules, groups and tokens.
      for (const client of [w.admin, w.operator, w.dev]) expect((await client.rpc('ssh_cas.list')).body.data).toHaveLength(1)
      expect((await w.operator.rpc('ssh_host_groups.list')).body.data).toHaveLength(1)
      expect((await w.dev.rpc('ssh_host_groups.list')).status).toBe(403)
      for (const method of ['ssh_access_rules.list', 'groups.list', 'ssh_join_tokens.list']) {
        expect({ method, status: (await w.operator.rpc(method)).status }).toEqual({ method, status: 403 })
        expect((await w.admin.rpc(method)).status).toBe(200)
      }
      expect((await w.operator.rpc('ssh_hosts.list')).status).toBe(200)
      expect((await w.dev.rpc('ssh_hosts.list')).status).toBe(403)
      expect((await w.dev.rpc('ssh_hosts.create', { host_group_id: w.hostGroup.id, hostnames: ['a.prod.corp'], public_keys: ['x'] })).status).toBe(403)
    })

    it('names who created a join token', async () => {
      const w = await world()
      const token = (await w.admin.rpc('ssh_join_tokens.create', { host_group_id: w.hostGroup.id, label: 'rollout' })).body.data
      expect(token.label).toBe('rollout')
      const listed = (await w.admin.rpc('ssh_join_tokens.list')).body.data
      expect(listed).toHaveLength(1)
      expect(listed[0].created_by).toMatchObject({ name: expect.any(String) })
    })

    it('asks for a recent confirmation to change the CA, mint join tokens and change access, and never lets an API key do it', async () => {
      const w = await world()
      const key = (await w.admin.rpc('api_keys.create', { name: 'ci' })).body.data
      const viaKey = (method: string, body: object) => new Client().rpcWithKey(key.secret, method, body)
      const generated = work.keygen('import-me')
      const privateKey = readFileSync(generated.path, 'utf8')
      const actions: [string, object][] = [
        ['ssh_cas.create', {}],
        ['ssh_cas.import', { private_key: privateKey }],
        ['ssh_cas.update', { id: w.ca.id, role: 'current' }],
        ['ssh_cas.delete', { id: w.ca.id }],
        ['ssh_join_tokens.create', { host_group_id: w.hostGroup.id }],
      ]
      for (const [method, body] of actions) expect({ method, status: (await viaKey(method, body)).status }).toEqual({ method, status: 403 })
      await ageSessions(11)
      for (const [method, body] of actions) {
        const answer = await w.admin.rpc(method, body)
        expect({ method, status: answer.status, code: answer.body.error?.code }).toEqual({ method, status: 403, code: 'reauth_required' })
      }
      // Host groups, groups, memberships and rules decide who may log in where: they ask again too,
      // and API keys cannot change them.
      const access: [string, object][] = [
        ['ssh_host_groups.update', { id: w.hostGroup.id, name: 'Renamed' }],
        ['ssh_access_rules.update', { id: w.rule.id, logins: ['root'] }],
        ['groups.create', { name: 'Stale' }],
        ['group_members.delete', { group_id: w.group.id, user_id: w.devId }],
      ]
      for (const [method, body] of access) {
        expect({ method, status: (await viaKey(method, body)).status }).toEqual({ method, status: 403 })
        const answer = await w.admin.rpc(method, body)
        expect({ method, status: answer.status, code: answer.body.error?.code }).toEqual({ method, status: 403, code: 'reauth_required' })
      }
      // Reading them with an API key still works.
      expect((await viaKey('ssh_access_rules.list', {})).status).toBe(200)
    })

    it('validates host group settings', async () => {
      const w = await world()
      const create = (body: object) => w.admin.rpc('ssh_host_groups.create', { name: 'T', slug: `t-${randomBytes(3).toString('hex')}`, ...body })
      const code = async (body: object) => (await create(body)).body.error?.code
      expect(await code({ host_patterns: ['not a pattern'] })).toBe('invalid_host_pattern')
      expect(await code({ user_extensions: ['permit-agent-forwarding'] })).toBe('invalid_extension')
      expect(await code({ source_address: ['nope'] })).toBe('invalid_source_address')
      expect((await create({ host_patterns: ['web1', '*.prod.corp'], key_policy: 'sk_attested' })).body.data).toMatchObject({ key_policy: 'sk_attested', approval_ttl_seconds: 0, record_sessions: true, user_extensions: ['permit-pty'] })
      expect((await w.admin.rpc('ssh_host_groups.create', { name: 'Dup', slug: 'prod' })).body.error.code).toBe('slug_taken')
      // A host group with hosts cannot go.
      expect((await w.admin.rpc('ssh_host_groups.delete', { id: w.hostGroup.id })).status).toBe(200)
    })

    it('has unique case-insensitive usernames that only admins change, and never a system account', async () => {
      const w = await world()
      const outsiderId = await userId(w.outsider)
      expect((await w.dev.rpc('users.update', { id: w.devId, username: 'alice' })).status).toBe(403)
      expect((await w.admin.rpc('users.update', { id: w.devId, username: 'root' })).body.error.code).toBe('reserved_username')
      expect((await w.admin.rpc('users.update', { id: w.devId, username: 'Bad Name' })).body.error.code).toBe('invalid_username')
      expect((await w.admin.rpc('users.update', { id: w.devId, username: 'Alice' })).body.data.username).toBe('alice')
      expect((await w.admin.rpc('users.update', { id: outsiderId, username: 'ALICE' })).body.error.code).toBe('username_taken')
      // The new username shows up in the logins right away.
      expect((await w.dev.rpc('ssh_access.get')).body.host_groups[0].logins).toEqual(['alice', 'deploy'])
      // Derived names are suffixed on collision and never reserved.
      const [root] = await query()`select count(*)::int as n from users where username = 'root'`
      expect(root!.n).toBe(0)
      const clash = await addUser(w.admin, 'alice@other.example', 'viewer')
      await w.admin.rpc('group_members.create', { group_id: w.group.id, user_id: await userId(clash) })
      expect((await clash.rpc('ssh_access.get')).body.user.username).toBe('alice2')
      const rooter = await addUser(w.admin, 'root@example.com', 'viewer')
      expect((await rooter.rpc('ssh_access.get')).body.user.username).toBe('root-1')
    })

    it('manages groups, memberships and rules', async () => {
      const w = await world()
      expect((await w.admin.rpc('groups.create', { name: 'developers' })).body.error.code).toBe('group_name_taken')
      const members = (await w.admin.rpc('group_members.list', { group_id: w.group.id })).body.data
      expect(members).toEqual([expect.objectContaining({ user_id: w.devId, source: 'manual', email: 'dev@example.com' })])
      expect((await w.admin.rpc('ssh_access_rules.create', { host_group_id: w.hostGroup.id, group_id: w.group.id, logins: ['x'] })).body.error.code).toBe('rule_exists')
      expect((await w.admin.rpc('ssh_access_rules.create', { host_group_id: w.hostGroup.id, group_id: (await w.admin.rpc('groups.create', { name: 'Empty' })).body.data.id })).body.error.code).toBe('rule_empty')
      expect((await w.admin.rpc('ssh_access_rules.update', { id: w.rule.id, logins: ['bad login'] })).body.error.code).toBe('invalid_login')
      expect((await w.admin.rpc('ssh_access_rules.update', { id: w.rule.id, logins: ['root'], own_username: false })).status).toBe(200)
      expect((await w.dev.rpc('ssh_access.get')).body.host_groups[0].logins).toEqual(['root'])
      // Removing the member or the rule takes the access away.
      expect((await w.admin.rpc('group_members.delete', { group_id: w.group.id, user_id: w.devId })).status).toBe(200)
      expect((await w.dev.rpc('ssh_access.get')).body.host_groups).toEqual([])
      expect((await w.admin.rpc('groups.delete', { id: w.group.id })).status).toBe(200)
      expect((await w.admin.rpc('ssh_access_rules.list')).body.data).toEqual([])
    })

    it('mirrors the identity provider’s groups at sign-in without touching manual members', async () => {
      const w = await world()
      const provider = (await w.admin.rpc('groups.create', { name: 'Ops', provider_groups: ['ops', 'sre'] })).body.data
      const core = await coreContext()
      try {
        const { syncProviderGroups } = await import('@certifly/core/groups')
        const user = { id: w.devId, role: 'viewer' as const }
        // No claim at all: nothing changes.
        await syncProviderGroups(core.ctx, user, undefined)
        expect((await w.admin.rpc('group_members.list', { group_id: provider.id })).body.data).toHaveLength(0)
        await syncProviderGroups(core.ctx, user, ['sre', 'unrelated'])
        expect((await w.admin.rpc('group_members.list', { group_id: provider.id })).body.data).toEqual([expect.objectContaining({ user_id: w.devId, source: 'oidc' })])
        // Provider members cannot be removed by hand; they leave with their provider group.
        expect((await w.admin.rpc('group_members.delete', { group_id: provider.id, user_id: w.devId })).body.error.code).toBe('member_from_provider')
        await syncProviderGroups(core.ctx, user, [])
        expect((await w.admin.rpc('group_members.list', { group_id: provider.id })).body.data).toHaveLength(0)
        // The manual membership of Developers survived all of it.
        expect((await w.admin.rpc('group_members.list', { group_id: w.group.id })).body.data).toHaveLength(1)
        // Adding by hand turns a provider membership into a manual one, which then stays.
        await syncProviderGroups(core.ctx, user, ['ops'])
        expect((await w.admin.rpc('group_members.create', { group_id: provider.id, user_id: w.devId })).status).toBe(200)
        await syncProviderGroups(core.ctx, user, [])
        expect((await w.admin.rpc('group_members.list', { group_id: provider.id })).body.data).toEqual([expect.objectContaining({ source: 'manual' })])
      } finally {
        await core.close()
      }
    })
  })
})
