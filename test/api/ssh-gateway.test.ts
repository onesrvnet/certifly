import { createHash, randomBytes } from 'node:crypto'
import { chmodSync, existsSync, mkdirSync, readFileSync, rmSync, statSync } from 'node:fs'
import { join } from 'node:path'
import { setup, url } from '@nuxt/test-utils/e2e'
import { afterAll, beforeEach, describe, expect, it, vi } from 'vitest'
import { addUser, ageSessions, Client, coreContext, query, resetState, serverOptions, setupAdmin, userId } from '../helpers'
import { hasSshKeygen, sshWorkdir } from '../support/ssh'

const work = sshWorkdir()
afterAll(() => work.cleanup())

const NAMESPACE = 'certifly-gateway@certifly'
const LAPTOP = '192.0.2.10'

describe.skipIf(!hasSshKeygen)('ssh gateways and their sessions', async () => {
  await setup(serverOptions)
  beforeEach(resetState)
  vi.setConfig({ testTimeout: 90_000 })

  let names = 0
  const newKey = () => work.keygen(`gw-${names++}`)

  async function addGateway(admin: Client, name = 'Jump') {
    const created = await admin.rpc('ssh_gateways.create', { name, public_host: 'ssh.example.com', source_addresses: ['203.0.113.5'] })
    expect(created.status).toBe(200)
    const [identity, host_key] = [newKey(), newKey()]
    const enrolled = await new Client().rpc('ssh_gateways.enroll', { token: created.body.data.setup_token, public_key: identity.pub, host_public_key: host_key.pub, version: '1.0' })
    expect(enrolled.status).toBe(200)
    const signIn = (timestamp = Date.now(), key = identity.path, audience = enrolled.body.audience as string) =>
      new Client().rpc('ssh_gateways.sign_in', { gateway_id: created.body.data.id, timestamp, signature: work.sign(key, `certifly gateway sign-in\n${audience}\n${created.body.data.id}\n${timestamp}`, NAMESPACE) })
    return { id: created.body.data.id as string, setup_token: created.body.data.setup_token as string, identity, host_key, signIn }
  }

  const caller = (token: string) => (method: string, body: unknown = {}) => new Client().rpcWithKey(token, method, body)

  /** An instance with a signed-in gateway, a host behind it, and Dev, who may log in as themselves or `deploy`. */
  async function world() {
    const admin = await setupAdmin()
    const dev = await addUser(admin, 'dev@example.com', 'viewer')
    const devId = await userId(dev)
    const gateway = await addGateway(admin)
    const gw = caller((await gateway.signIn()).body.access_token)
    const hostGroup = (
      await admin.rpc('ssh_host_groups.create', { name: 'Prod', slug: 'prod', host_patterns: ['*.prod.corp'], user_extensions: ['permit-pty'], gateway_id: gateway.id })
    ).body.data
    const hostKey = newKey()
    const host = (await admin.rpc('ssh_hosts.create', { host_group_id: hostGroup.id, hostnames: ['web1.prod.corp'], public_keys: [hostKey.pub], address: '10.0.0.7', port: 2200 })).body.data
    const group = (await admin.rpc('groups.create', { name: 'Developers' })).body.data
    await admin.rpc('group_members.create', { group_id: group.id, user_id: devId })
    const rule = (await admin.rpc('ssh_access_rules.create', { host_group_id: hostGroup.id, group_id: group.id, logins: ['deploy'], own_username: true })).body.data
    const key = newKey()
    const registered = await dev.rpc('ssh_user_keys.create', { name: 'Laptop', public_key: key.pub })
    expect(registered.status).toBe(200)
    const start = (input: object = {}) => gw('ssh_gateway_sessions.start', { public_key: key.pub, host: 'web1', source_ip: LAPTOP, ...input })
    const sign = (session_id: string) => gw('ssh_gateway_sessions.sign', { session_id, public_key: newKey().pub })
    /** A session that has gone all the way to the host. */
    const connect = async (input: object = {}) => {
      const id = (await start(input)).body.data.session_id as string
      expect((await dev.rpc('ssh_session_requests.approve', { id })).status).toBe(200)
      expect((await sign(id)).status).toBe(200)
      return id
    }
    const sync = async (...session_ids: string[]) => (await gw('ssh_gateway_sessions.sync', { session_ids })).body.end as { session_id: string; reason: string }[]
    return { admin, dev, devId, gateway, gw, hostGroup, host, hostKey, group, rule, key, keyId: registered.body.data.id as string, start, sign, connect, sync }
  }

  it('tells people where to connect, and who may see gateways, sessions and recordings', async () => {
    const w = await world()
    const access = (await w.dev.rpc('ssh_access.get')).body.host_groups
    expect(access).toMatchObject([{ gateway: { name: 'Jump', public_host: 'ssh.example.com', public_port: 2222 } }])
    await w.admin.rpc('ssh_host_groups.update', { id: w.hostGroup.id, gateway_id: null })
    expect((await w.dev.rpc('ssh_access.get')).body.host_groups[0].gateway).toBeNull()

    const operator = await addUser(w.admin, 'op@example.com', 'operator')
    const may = async (who: Client) => {
      const { read_ssh_gateways, manage_ssh_gateways, read_all_ssh_sessions, read_ssh_recordings } = (await who.rpc('sessions.get')).body.data.instance.permissions
      return [read_ssh_gateways, manage_ssh_gateways, read_all_ssh_sessions, read_ssh_recordings]
    }
    expect(await may(w.admin)).toEqual([true, true, true, true])
    expect(await may(operator)).toEqual([true, false, false, false])
    expect(await may(w.dev)).toEqual([false, false, false, false])
  })

  it('shows and ends only one’s own sessions with a command-line sign-in, also for an admin', async () => {
    const w = await world()
    const id = await w.connect()
    const signIn = async (who: Client) => {
      const verifier = randomBytes(32).toString('base64url')
      const start = (await new Client().rpc('cli_logins.start', { code_challenge: createHash('sha256').update(verifier).digest('base64url'), machine: { hostname: 'laptop', os: 'linux' } })).body
      expect((await who.rpc('cli_logins.approve', { login_id: start.login_id })).status).toBe(200)
      return caller((await new Client().rpc('cli_logins.poll', { device_code: start.device_code, code_verifier: verifier })).body.token)
    }
    const [admin, dev] = [await signIn(w.admin), await signIn(w.dev)]
    expect((await w.admin.rpc('ssh_sessions.list')).body.data).toHaveLength(1)
    expect((await admin('ssh_sessions.list')).body.data).toEqual([])
    expect((await admin('ssh_sessions.end', { id })).status).toBe(404)
    for (const list of ['ssh_user_keys.list', 'ssh_security_keys.list']) expect((await admin(list, { user_id: w.devId })).status).toBe(404)
    expect((await dev('ssh_user_keys.list')).body.data).toMatchObject([{ name: 'Laptop' }])
    expect((await dev('ssh_sessions.list')).body.data).toMatchObject([{ id, status: 'active' }])
    expect((await dev('ssh_sessions.end', { id })).status).toBe(200)
    expect(await w.sync(id)).toEqual([{ session_id: id, reason: 'ended_by_user' }])
  })

  it('registers a gateway once and signs it in only with its own key and fresh statements', async () => {
    const admin = await setupAdmin()
    const operator = await addUser(admin, 'op@example.com', 'operator')
    const viewer = await addUser(admin, 'v@example.com', 'viewer')
    const input = { name: 'Jump', public_host: 'ssh.example.com', source_addresses: ['203.0.113.5'] }
    expect((await operator.rpc('ssh_gateways.create', input)).status).toBe(403)
    expect((await admin.rpc('ssh_gateways.create', { ...input, source_addresses: [] })).body.error.code).toBe('invalid_source_address')
    expect((await admin.rpc('ssh_gateways.create', { ...input, public_port: 0 })).body.error.code).toBe('invalid_port')

    const gateway = await addGateway(admin)
    expect((await admin.rpc('ssh_gateways.create', { ...input, name: 'JUMP' })).body.error.code).toBe('gateway_name_taken')
    const shown = (await operator.rpc('ssh_gateways.get', { id: gateway.id })).body.data
    expect(shown).toMatchObject({ enrolled: true, public_port: 2222, version: '1.0', permissions: { read: true, manage: false } })
    expect(shown).not.toHaveProperty('setup_token')
    expect((await viewer.rpc('ssh_gateways.list')).status).toBe(403)

    // The token registers one key. A repeated call with that key is a retry; another key is refused.
    const enroll = (public_key: string, token = gateway.setup_token) => new Client().rpc('ssh_gateways.enroll', { token, public_key, host_public_key: gateway.host_key.pub })
    expect((await enroll(gateway.identity.pub)).status).toBe(200)
    expect((await enroll(newKey().pub)).body.error.code).toBe('invalid_token')

    const at = Date.now()
    const signedIn = await gateway.signIn(at)
    expect(signedIn.status).toBe(200)
    // The same statement again, an older one, another key, another instance, a wrong clock.
    for (const attempt of [gateway.signIn(at), gateway.signIn(at - 1000), gateway.signIn(Date.now(), newKey().path), gateway.signIn(Date.now(), undefined, 'https://other.example')]) {
      expect((await attempt).body.error.code).toBe('gateway_not_verified')
    }
    expect((await gateway.signIn(Date.now() - 10 * 60_000)).body.error.code).toBe('gateway_clock_skew')

    // The token opens the gateway endpoints and nothing else, and nobody else opens those.
    const gw = caller(signedIn.body.access_token)
    expect((await gw('ssh_gateway_sessions.sync', { session_ids: [] })).status).toBe(200)
    expect((await gw('ssh_gateways.list')).status).toBe(401)
    expect((await gw('ssh_sessions.list')).status).toBe(401)
    expect((await admin.rpc('ssh_gateway_sessions.sync', { session_ids: [] })).status).toBe(401)

    // Signing in again replaces the token; a new setup token replaces the key.
    const next = await gateway.signIn()
    expect((await gw('ssh_gateway_sessions.sync', { session_ids: [] })).status).toBe(401)
    const { setup_token } = (await admin.rpc('ssh_gateways.regenerate_setup_token', { id: gateway.id })).body.data
    expect((await caller(next.body.access_token)('ssh_gateway_sessions.sync', { session_ids: [] })).status).toBe(200)
    expect((await enroll(newKey().pub, setup_token)).status).toBe(200)
    expect((await caller(next.body.access_token)('ssh_gateway_sessions.sync', { session_ids: [] })).status).toBe(401)
    expect((await gateway.signIn()).body.error.code).toBe('gateway_not_verified')

    await ageSessions(11)
    expect((await admin.rpc('ssh_gateways.delete', { id: gateway.id })).body.error.code).toBe('reauth_required')
  })

  it('saves a new host key only for operators and admins, and only while the session is connecting', async () => {
    const w = await world()
    const saved = async () => (await w.admin.rpc('ssh_hosts.get', { id: w.host.id })).body.data.public_keys
    const line = (pub: string) => pub.split(' ').slice(0, 2).join(' ')
    const before = await saved()
    const shown = newKey()
    const accept = (session_id: string, host_public_key = shown.pub) => w.gw('ssh_gateway_hosts.update', { session_id, host_public_key, public_key: newKey().pub })
    const open = async () => {
      const id = (await w.start({ login: 'deploy' })).body.data.session_id as string
      expect((await accept(id)).body.error.code).toBe('ssh_session_not_waiting')
      expect((await w.dev.rpc('ssh_session_requests.approve', { id })).status).toBe(200)
      return { id, target: (await w.sign(id)).body.data }
    }

    const viewer = await open()
    expect(viewer.target.can_accept_host_key).toBe(false)
    expect((await accept(viewer.id)).status).toBe(403)
    expect(await saved()).toEqual(before)

    await w.admin.rpc('users.update', { id: w.devId, role: 'operator' })
    const { id, target } = await open()
    expect(target.can_accept_host_key).toBe(true)
    expect((await w.dev.rpc('ssh_gateway_hosts.update', { session_id: id, host_public_key: shown.pub, public_key: newKey().pub })).status).toBe(401)
    const accepted = await accept(id)
    expect(accepted.body.data).toMatchObject({ login: 'deploy', host_public_keys: [line(shown.pub)] })
    expect(work.describe(accepted.body.data.certificate).stdout).toContain(`Key ID: "certifly:dev@example.com:${id}"`)
    expect(await saved()).toEqual([line(shown.pub)])
    const [event] = await query()`select actor_type, data from events where name = 'ssh_hosts.update' and subject_id = ${w.host.id} order by created_at desc limit 1`
    expect(event).toMatchObject({ actor_type: 'ssh_gateway', data: { user_id: w.devId, session_id: id, replaced: [expect.stringMatching(/^SHA256:/)] } })

    // Once the gateway got through to the host there is nothing left to accept.
    await w.gw('ssh_gateway_sessions.update', { session_id: id, client_key_exchange: 'curve25519-sha256', host_key_exchange: 'curve25519-sha256' })
    expect((await accept(id, newKey().pub)).body.error.code).toBe('ssh_session_not_waiting')
    expect(await saved()).toEqual([line(shown.pub)])
  })

  it('signs again for a session that did not reach its host, but not for long', async () => {
    const w = await world()
    const id = await w.connect({ login: 'deploy' })
    const retry = () => w.gw('ssh_gateway_sessions.sign', { session_id: id, public_key: newKey().pub, retry: true })
    expect((await w.sign(id)).body.error.code).toBe('ssh_session_not_approved')
    expect((await retry()).body.data).toMatchObject({ login: 'deploy' })
    await query()`update ssh_sessions set started_at = now() - interval '16 minutes' where id = ${id}`
    expect((await retry()).body.error.code).toBe('ssh_session_not_approved')
    await query()`update ssh_sessions set started_at = now() where id = ${id}`
    await w.dev.rpc('ssh_sessions.end', { id })
    expect((await retry()).body.error.code).toBe('ssh_session_not_approved')
  })

  it('hands out the script that installs a gateway, without a sign-in', async () => {
    const answer = await fetch(url('/api/pki/ssh/gateway.sh'))
    expect([answer.status, answer.headers.get('content-type')]).toEqual([200, 'text/x-shellscript; charset=utf-8'])
    expect(await answer.text()).toContain(`server='${process.env.URL}'`)
  })

  it('opens a session after approval in the browser, with a certificate for that login only', async () => {
    const w = await world()
    expect((await w.gw('ssh_gateway_sessions.identify', { public_key: w.key.pub })).body.data).toMatchObject({ user: { id: w.devId }, security_key: false })
    expect((await w.gw('ssh_gateway_sessions.identify', { public_key: newKey().pub })).body.data).toBeNull()

    const started = (await w.start({ login: 'deploy' })).body.data
    expect(started).toMatchObject({ status: 'pending', host_name: 'web1.prod.corp', login: 'deploy' })
    expect(started.approval.url).toBe(`${process.env.URL}/ssh/sessions/${started.session_id}/approve`)
    const id = started.session_id
    expect((await w.gw('ssh_gateway_sessions.poll', { session_id: id })).body).toEqual({ status: 'pending' })
    expect((await w.sign(id)).body.error.code).toBe('ssh_session_not_approved')

    // Only the person themselves, in a freshly confirmed browser session. Not even an admin.
    expect((await w.admin.rpc('ssh_session_requests.approve', { id })).status).toBe(404)
    expect((await new Client().rpc('ssh_session_requests.approve', { id })).status).toBe(401)
    const apiKey = (await w.dev.rpc('api_keys.create', { name: 'k' })).body.data.secret as string
    expect((await new Client().rpcWithKey(apiKey, 'ssh_session_requests.approve', { id })).status).toBe(403)
    expect((await w.dev.rpc('ssh_session_requests.get', { id })).body.data).toMatchObject({ user_code: started.approval.user_code, login: 'deploy', source_ip: LAPTOP })
    expect((await w.dev.rpc('ssh_session_requests.approve', { id })).status).toBe(200)
    expect((await w.gw('ssh_gateway_sessions.poll', { session_id: id })).body).toEqual({ status: 'approved' })

    const target = (await w.sign(id)).body.data
    expect(target).toMatchObject({ login: 'deploy', address: '10.0.0.7', port: 2200, recorded: true, port_forwarding: false, host_public_keys: [w.hostKey.pub.split(' ').slice(0, 2).join(' ')] })
    const text = work.describe(target.certificate).stdout
    expect(text).toMatch(/Principals:\s+deploy\s+Critical Options:\s+source-address 203\.0\.113\.5\s+Extensions:\s+permit-pty\s*$/)
    expect(text).toContain(`Key ID: "certifly:dev@example.com:${id}"`)
    const [, from, to] = text.match(/Valid: from (\S+) to (\S+)/)!
    expect(Date.parse(to!) - Date.parse(from!)).toBeLessThanOrEqual(4 * 60_000)

    // One certificate per session, and each connection is asked about again.
    expect((await w.sign(id)).body.error.code).toBe('ssh_session_not_approved')
    expect((await w.start()).body.data).toMatchObject({ status: 'pending', login: 'dev' })

    const keyExchange = async () => (await w.dev.rpc('ssh_sessions.get', { id })).body.data.key_exchange
    expect(await keyExchange()).toBeNull()
    const exchanges = { session_id: id, client_key_exchange: 'mlkem768x25519-sha256', host_key_exchange: 'curve25519-sha256' }
    expect((await w.gw('ssh_gateway_sessions.update', exchanges)).status).toBe(200)
    expect(await keyExchange()).toEqual({ client: 'mlkem768x25519-sha256', host: 'curve25519-sha256', client_quantum_safe: true, host_quantum_safe: false })
    expect((await w.gw('ssh_gateway_sessions.update', { ...exchanges, host_key_exchange: 'a b' })).status).toBe(400)
    expect((await w.dev.rpc('ssh_gateway_sessions.update', exchanges)).status).toBe(401)

    expect((await w.gw('ssh_gateway_sessions.end', { session_id: id, reason: 'closed' })).status).toBe(200)
    expect((await w.dev.rpc('ssh_sessions.get', { id })).body.data).toMatchObject({ status: 'ended', end_reason: 'closed', recorded: true })
    const [host] = (await w.admin.rpc('ssh_hosts.list')).body.data
    expect(host.last_session_at).toBe((await w.dev.rpc('ssh_sessions.get', { id })).body.data.started_at)
    const events = (await query()`select name from events where subject_id = ${id} order by created_at`).map((e) => e.name)
    expect(events).toEqual(['ssh_sessions.approve', 'ssh_sessions.connect', 'ssh_sessions.end'])
  })

  it('refuses what the rules do not allow', async () => {
    const w = await world()
    const code = async (input: object) => (await w.start(input)).body.error?.code
    expect(await code({ public_key: newKey().pub })).toBe('ssh_key_not_registered')
    expect(await code({ host: 'web2' })).toBe('ssh_host_not_found')
    expect(await code({ login: 'root' })).toBe('ssh_login_not_allowed')

    // A key belongs to one person.
    expect((await w.admin.rpc('ssh_user_keys.create', { name: 'Copy', public_key: w.key.pub })).body.error.code).toBe('ssh_key_already_registered')
    expect((await w.admin.rpc('ssh_user_keys.list', { user_id: w.devId })).body.data).toHaveLength(1)
    expect((await w.dev.rpc('ssh_user_keys.list', { user_id: await userId(w.admin) })).status).toBe(404)

    // Two hosts with the same short name need the full one.
    await w.admin.rpc('ssh_host_groups.update', { id: w.hostGroup.id, host_patterns: ['*.prod.corp', '*.eu.corp'] })
    expect((await w.admin.rpc('ssh_hosts.create', { host_group_id: w.hostGroup.id, hostnames: ['web1.eu.corp'], public_keys: [newKey().pub] })).status).toBe(200)
    expect(await code({})).toBe('ssh_host_ambiguous')
    expect((await w.start({ host: 'web1.prod.corp' })).status).toBe(200)

    const only = (settings: object) => w.admin.rpc('ssh_host_groups.update', { id: w.hostGroup.id, ...settings })
    await only({ key_policy: 'sk' })
    expect(await code({ host: 'web1.prod.corp' })).toBe('ssh_key_policy')
    await only({ key_policy: 'any', source_address: ['198.51.100.0/24'] })
    expect(await code({ host: 'web1.prod.corp' })).toBe('ssh_source_address')
    // IPv4 written as IPv6 is the same address.
    expect((await w.start({ host: 'web1.prod.corp', source_ip: '::ffff:198.51.100.9' })).status).toBe(200)

    // A second gateway can neither reach these hosts nor touch the first one's sessions.
    await only({ source_address: [] })
    const session_id = (await w.start({ host: 'web1.prod.corp' })).body.data.session_id
    const other = caller((await (await addGateway(w.admin, 'Other')).signIn()).body.access_token)
    expect((await other('ssh_gateway_sessions.start', { public_key: w.key.pub, host: 'web1.prod.corp', source_ip: LAPTOP })).body.error.code).toBe('ssh_host_not_found')
    expect((await other('ssh_gateway_sessions.poll', { session_id })).status).toBe(404)
    expect((await other('ssh_gateway_sessions.end', { session_id, reason: 'closed' })).status).toBe(404)
    // Nor can anyone report on a session that has not connected.
    const exchanges = { session_id, client_key_exchange: 'curve25519-sha256', host_key_exchange: 'curve25519-sha256' }
    expect((await other('ssh_gateway_sessions.update', exchanges)).status).toBe(404)
    expect((await w.gw('ssh_gateway_sessions.update', exchanges)).status).toBe(404)

    // Access that went away while the person was approving.
    await w.dev.rpc('ssh_session_requests.approve', { id: session_id })
    await w.admin.rpc('group_members.delete', { group_id: w.group.id, user_id: w.devId })
    expect((await w.sign(session_id)).body.error.code).toBe('ssh_no_access')
  })

  it('lists the hosts a key can reach through this gateway', async () => {
    const w = await world()
    const list = (input: object = {}, gw = w.gw) => gw('ssh_gateway_hosts.list', { public_key: w.key.pub, source_ip: LAPTOP, ...input })
    expect((await list()).body.data).toMatchObject([{ name: 'web1.prod.corp', host_group: { slug: 'prod' }, logins: ['dev', 'deploy'] }])
    expect((await list({ public_key: newKey().pub })).body.error.code).toBe('ssh_key_not_registered')
    const other = caller((await (await addGateway(w.admin, 'Other')).signIn()).body.access_token)
    expect((await list({}, other)).body.data).toEqual([])
    expect((await w.admin.rpc('ssh_gateway_hosts.list', { public_key: w.key.pub, source_ip: LAPTOP })).status).toBe(401)
    // What the rules would refuse is not offered.
    await w.admin.rpc('ssh_host_groups.update', { id: w.hostGroup.id, source_address: ['198.51.100.0/24'] })
    expect((await list()).body.data).toEqual([])
    expect((await list({ source_ip: '198.51.100.9' })).body.data).toHaveLength(1)
  })

  it('needs a fresh confirmation to approve, and stops after a denial or too long', async () => {
    const w = await world()
    const [denied, late] = [(await w.start()).body.data.session_id, (await w.start()).body.data.session_id]
    await ageSessions(11)
    expect((await w.dev.rpc('ssh_session_requests.approve', { id: denied })).body.error.code).toBe('reauth_required')
    expect((await w.dev.rpc('ssh_session_requests.deny', { id: denied })).status).toBe(200)
    expect((await w.gw('ssh_gateway_sessions.poll', { session_id: denied })).body.error.code).toBe('ssh_session_denied')
    await query()`update ssh_sessions set expires_at = now() - interval '1 second' where id = ${late}`
    expect((await w.gw('ssh_gateway_sessions.poll', { session_id: late })).body.error.code).toBe('ssh_session_expired')
    expect((await w.dev.rpc('ssh_session_requests.get', { id: late })).status).toBe(404)
    // The person closed ssh while it waited: nothing is left to approve.
    const withdrawn = (await w.start()).body.data.session_id
    await w.gw('ssh_gateway_sessions.end', { session_id: withdrawn, reason: 'closed' })
    expect((await w.dev.rpc('ssh_session_requests.get', { id: withdrawn })).status).toBe(404)
    await ageSessions(0)
    expect((await w.dev.rpc('ssh_session_requests.approve', { id: withdrawn })).status).toBe(404)
    // A key cannot flood its owner with requests.
    for (let i = 0; i < 10; i++) expect((await w.start()).status).toBe(200)
    expect((await w.start()).status).toBe(429)
  })

  it('remembers an approval only where the host group says so, and not after a session was ended by hand', async () => {
    const w = await world()
    expect((await w.admin.rpc('ssh_host_groups.update', { id: w.hostGroup.id, approval_ttl_seconds: 100_000 })).body.error.code).toBe('invalid_ttl')
    await w.admin.rpc('ssh_host_groups.update', { id: w.hostGroup.id, approval_ttl_seconds: 3600 })
    const first = await w.connect()
    const second = (await w.start({ login: 'deploy' })).body.data
    expect(second).toMatchObject({ status: 'approved', approval: null })
    expect((await w.sign(second.session_id)).status).toBe(200)
    expect((await w.dev.rpc('ssh_sessions.get', { id: second.session_id })).body.data.approved_by_session_id).toBe(first)
    // Another address, or another key of the same person, is asked again.
    expect((await w.start({ source_ip: '192.0.2.11' })).body.data.status).toBe('pending')
    const key = newKey()
    await w.dev.rpc('ssh_user_keys.create', { name: 'Desktop', public_key: key.pub })
    expect((await w.start({ public_key: key.pub })).body.data.status).toBe('pending')
    // It runs from the approval in the browser, so using it does not make it last longer.
    await query()`update ssh_sessions set approved_at = now() - interval '61 minutes' where id = ${first}`
    expect((await w.start()).body.data.status).toBe('pending')
    await query()`update ssh_sessions set approved_at = now() - interval '1 minute' where id = ${first}`
    expect((await w.start()).body.data.status).toBe('approved')
    expect((await w.admin.rpc('ssh_sessions.end', { id: second.session_id })).status).toBe(200)
    expect((await w.start()).body.data.status).toBe('pending')
  })

  it('tells the gateway to end sessions someone stopped or that lost their access', async () => {
    const w = await world()
    const outsider = await addUser(w.admin, 'out@example.com', 'operator')
    const [a, b] = [await w.connect(), await w.connect({ login: 'deploy' })]
    expect(await w.sync(a, b)).toEqual([])

    // People see and end their own; admins everyone's; others find nothing.
    expect((await outsider.rpc('ssh_sessions.list')).body.data).toEqual([])
    expect((await outsider.rpc('ssh_sessions.end', { id: a })).status).toBe(404)
    expect((await w.admin.rpc('ssh_sessions.list', { status: 'active' })).body.data).toHaveLength(2)
    expect((await w.admin.rpc('ssh_sessions.end', { id: a })).status).toBe(200)
    expect(await w.sync(a, b)).toEqual([{ session_id: a, reason: 'ended_by_admin' }])
    await w.gw('ssh_gateway_sessions.end', { session_id: a, reason: 'closed' })
    expect((await w.dev.rpc('ssh_sessions.get', { id: a })).body.data).toMatchObject({ status: 'ended', end_reason: 'ended_by_admin' })

    // A login that left the rule ends only the sessions that use it.
    const own = await w.connect()
    await w.admin.rpc('ssh_access_rules.update', { id: w.rule.id, logins: [] })
    expect(await w.sync(b, own)).toEqual([{ session_id: b, reason: 'access_removed' }])
    await w.gw('ssh_gateway_sessions.end', { session_id: b, reason: 'closed' })
    // Revoking the key ends what it opened, and it opens nothing more.
    expect((await w.dev.rpc('ssh_user_keys.revoke', { id: w.keyId })).status).toBe(200)
    expect(await w.sync(own)).toEqual([{ session_id: own, reason: 'access_removed' }])
    expect((await w.start()).body.error.code).toBe('ssh_key_not_registered')
  })

  it('restores a revoked key, but only an admin undoes what an admin revoked', async () => {
    const w = await world()
    const id = w.keyId
    await w.dev.rpc('ssh_user_keys.revoke', { id })
    expect((await w.dev.rpc('ssh_user_keys.list')).body.data[0].permissions.restore).toBe(true)
    await ageSessions(11)
    expect((await w.dev.rpc('ssh_user_keys.restore', { id })).body.error.code).toBe('reauth_required')
    await ageSessions(0)
    expect((await w.dev.rpc('ssh_user_keys.restore', { id })).body.data.revoked_at).toBeNull()
    expect((await w.start()).status).toBe(200)

    await w.admin.rpc('ssh_user_keys.revoke', { id })
    expect((await w.dev.rpc('ssh_user_keys.restore', { id })).status).toBe(403)
    expect((await w.start()).body.error.code).toBe('ssh_key_not_registered')
    const outsider = await addUser(w.admin, 'out@example.com', 'operator')
    expect((await outsider.rpc('ssh_user_keys.restore', { id })).status).toBe(404)
    expect((await w.admin.rpc('ssh_user_keys.restore', { id })).status).toBe(200)
    expect((await w.start()).status).toBe(200)
  })

  it('closes the books on sessions a gateway lost, and on everything of a removed gateway', async () => {
    const w = await world()
    const [a, b, c] = [await w.connect(), await w.connect(), await w.connect()]
    const status = async (id: string) => (({ status, end_reason }) => [status, end_reason])((await w.dev.rpc('ssh_sessions.get', { id })).body.data)
    // A session that has only just connected may be missing from a list that was made before.
    await w.sync(b, c)
    expect(await status(a)).toEqual(['active', null])
    await query()`update ssh_sessions set started_at = now() - interval '1 minute'`
    await w.sync(b, c)
    expect(await status(a)).toEqual(['ended', 'lost'])

    const core = await coreContext()
    try {
      const { cleanupExpired } = await import('@certifly/core/cleanup')
      expect(await cleanupExpired(core.ctx)).toMatchObject({ ssh_sessions_lost: 0 })
      await query()`update ssh_sessions set status = 'ended' where id = ${b}`
      await query()`update ssh_gateways set last_seen_at = now() - interval '6 minutes'`
      expect(await cleanupExpired(core.ctx)).toMatchObject({ ssh_sessions_lost: 1 })
      expect(await status(c)).toEqual(['ended', 'lost'])
    } finally {
      await core.close()
    }

    const last = await w.connect()
    expect((await w.admin.rpc('ssh_gateways.delete', { id: w.gateway.id })).status).toBe(200)
    expect(await status(last)).toEqual(['ended', 'gateway_removed'])
    expect((await w.start()).status).toBe(401)
    expect((await w.admin.rpc('ssh_host_groups.get', { id: w.hostGroup.id })).body.data.gateway_id).toBeNull()
  })

  it('lets only admins decide whether a host is recorded', async () => {
    const w = await world()
    const operator = await addUser(w.admin, 'op@example.com', 'operator')
    expect((await operator.rpc('ssh_hosts.update', { id: w.host.id, port: 22 })).status).toBe(200)
    expect((await operator.rpc('ssh_hosts.update', { id: w.host.id, record_sessions: false })).status).toBe(403)
    expect((await w.admin.rpc('ssh_hosts.update', { id: w.host.id, record_sessions: false })).body.data.record_sessions).toBe(false)
    const id = await w.connect()
    expect((await w.dev.rpc('ssh_sessions.get', { id })).body.data.recorded).toBe(false)
  })

  describe('recordings', () => {
    const line = (text: string) => `${JSON.stringify([0.5, 'o', text])}\n`
    const b64 = (text: string) => Buffer.from(text).toString('base64')

    async function recorded() {
      const w = await world()
      const session_id = await w.connect()
      const created = await w.gw('ssh_gateway_recordings.create', { session_id, kind: 'shell' })
      expect(created.status).toBe(200)
      const id = created.body.data.recording_id as string
      const append = (index: number, text: string, last?: boolean) => w.gw('ssh_gateway_recordings.append', { recording_id: id, index, data: b64(text), last })
      return { ...w, session_id, id, append }
    }

    it('refuses to start a recording it cannot store', async () => {
      const w = await world()
      const session_id = await w.connect()
      const dir = process.env.RECORDINGS_DIR!
      const mode = statSync(dir).mode & 0o777
      // Emptied first: a subdirectory left by another recording would still take the file.
      rmSync(dir, { recursive: true, force: true })
      mkdirSync(dir, { mode: 0o500 })
      try {
        expect((await w.gw('ssh_gateway_recordings.create', { session_id, kind: 'shell' })).status).toBe(500)
        expect(await query()`select id from ssh_recordings`).toEqual([])
      } finally {
        chmodSync(dir, mode)
      }
      expect((await w.gw('ssh_gateway_recordings.create', { session_id, kind: 'shell' })).status).toBe(200)
    })

    it('stores what the gateway sends, encrypted, and plays it back to admins only', async () => {
      const w = await recorded()
      const secret = line('SECRET-ON-SCREEN äöü')
      expect((await w.append(0, secret)).status).toBe(200)
      // A retry after a lost answer changes nothing; a gap is refused.
      expect((await w.append(0, secret)).status).toBe(200)
      expect((await w.append(2, line('x'))).body.error.code).toBe('recording_chunk_order')

      const file = join(process.env.RECORDINGS_DIR!, w.id.slice(0, 2), `${w.id}.rec`)
      expect(readFileSync(file).includes('SECRET-ON-SCREEN')).toBe(false)
      expect(statSync(file).mode & 0o077).toBe(0)

      // Watching while the session runs: what there is, and where to go on.
      const live = (await w.admin.rpc('ssh_recordings.get', { id: w.id })).body.data
      expect(live).toMatchObject({ text: secret, complete: false, next: { index: 1 } })
      expect((await w.append(1, line('bye'), true)).status).toBe(200)
      expect((await w.append(2, line('more'))).body.error.code).toBe('recording_closed')
      expect((await w.admin.rpc('ssh_recordings.get', { id: w.id, ...live.next })).body.data).toMatchObject({ text: line('bye'), complete: true })
      expect((await w.admin.rpc('ssh_recordings.get', { id: w.id, index: 9, offset: 9 })).body.error.code).toBe('recording_part')
      // Starting to watch is logged once, not each part.
      expect(await query()`select data->>'session_id' as session from events where name = 'ssh_recordings.view'`).toEqual([{ session: w.session_id }])

      const list = (await w.admin.rpc('ssh_recordings.list', { session_id: w.session_id })).body.data
      expect(list).toMatchObject([{ id: w.id, session_id: w.session_id, kind: 'shell', permissions: { read: true, delete: true } }])
      const operator = await addUser(w.admin, 'op@example.com', 'operator')
      const apiKey = (await w.admin.rpc('api_keys.create', { name: 'k' })).body.data.secret as string
      for (const [method, body] of [['list', { session_id: w.session_id }], ['get', { id: w.id }], ['delete', { id: w.id }]] as const) {
        // Not the person who was recorded, not an operator, not an API key of an admin.
        for (const who of [w.dev, operator]) expect((await who.rpc(`ssh_recordings.${method}`, body)).status).toBe(403)
        expect((await new Client().rpcWithKey(apiKey, `ssh_recordings.${method}`, body)).status).toBe(403)
        expect((await w.gw(`ssh_recordings.${method}`, body)).status).toBe(401)
      }

      await ageSessions(11)
      expect((await w.admin.rpc('ssh_recordings.delete', { id: w.id })).body.error.code).toBe('reauth_required')
      await ageSessions(0)
      expect((await w.admin.rpc('ssh_recordings.delete', { id: w.id })).status).toBe(200)
      expect(existsSync(file)).toBe(false)
      expect((await w.admin.rpc('ssh_recordings.get', { id: w.id })).status).toBe(404)
    })

    it('takes recordings only for sessions of this gateway that are being recorded', async () => {
      const w = await recorded()
      const other = caller((await (await addGateway(w.admin, 'Other')).signIn()).body.access_token)
      expect((await other('ssh_gateway_recordings.create', { session_id: w.session_id, kind: 'shell' })).status).toBe(404)
      expect((await other('ssh_gateway_recordings.append', { recording_id: w.id, index: 0, data: b64('x') })).status).toBe(404)
      expect((await w.admin.rpc('ssh_gateway_recordings.create', { session_id: w.session_id, kind: 'shell' })).status).toBe(401)
      expect((await w.append(0, 'x'.repeat(512 * 1024 + 1))).status).toBe(400)

      // The rest may still arrive shortly after the end, but not later, and nothing new starts.
      await w.gw('ssh_gateway_sessions.end', { session_id: w.session_id, reason: 'closed' })
      expect((await w.append(0, line('rest'))).status).toBe(200)
      expect((await w.gw('ssh_gateway_recordings.create', { session_id: w.session_id, kind: 'shell' })).body.error.code).toBe('ssh_session_not_recorded')
      await query()`update ssh_sessions set ended_at = now() - interval '6 minutes'`
      expect((await w.append(1, line('late'))).body.error.code).toBe('recording_closed')

      await w.admin.rpc('ssh_hosts.update', { id: w.host.id, record_sessions: false })
      expect((await w.gw('ssh_gateway_recordings.create', { session_id: await w.connect(), kind: 'shell' })).body.error.code).toBe('ssh_session_not_recorded')
    })

    it('deletes recordings after the days in the settings', async () => {
      const w = await recorded()
      await w.append(0, line('old'), true)
      expect((await w.admin.rpc('settings.update', { key: 'ssh.recording_retention_days', value: 0 })).status).toBe(400)
      const { deleteExpiredSshRecordings } = await import('@certifly/core/ssh-recordings')
      const core = await coreContext()
      try {
        await query()`update ssh_recordings set created_at = now() - interval '89 days'`
        expect(await deleteExpiredSshRecordings(core.ctx)).toBe(0)
        expect((await w.admin.rpc('settings.update', { key: 'ssh.recording_retention_days', value: 30 })).status).toBe(200)
        expect(await deleteExpiredSshRecordings(core.ctx)).toBe(1)
      } finally {
        await core.close()
      }
      expect((await w.admin.rpc('ssh_recordings.get', { id: w.id })).status).toBe(404)
      expect(existsSync(join(process.env.RECORDINGS_DIR!, w.id.slice(0, 2), `${w.id}.rec`))).toBe(false)
    })

    it('moves SSH CA keys and recordings to a new master key', async () => {
      const w = await recorded()
      await w.append(0, line('kept'), true)
      const { rewrapCaKeys } = await import('@certifly/core/ca-keys')
      const { readSshRecording } = await import('@certifly/core/ssh-recordings')
      const { currentSshCa, sshCaSigner } = await import('@certifly/core/ssh-cas')
      const current = process.env.CERTIFLY_MASTER_KEY!
      const next = 'b2'.repeat(32)
      const both = await coreContext({ master_key: next, previous_master_keys: current })
      const fresh = await coreContext({ master_key: next })
      try {
        expect(await rewrapCaKeys(both.ctx)).toEqual({ rewrapped: 2 })
        expect(await rewrapCaKeys(both.ctx)).toEqual({ rewrapped: 0 })
        // Both work with the new master key alone.
        const actor = { id: await userId(w.admin), role: 'admin', kind: 'session' } as never
        await sshCaSigner(fresh.ctx, (await currentSshCa(fresh.ctx.db)).key).sign(new Uint8Array(8))
        expect((await readSshRecording(fresh.ctx, actor, { id: w.id })).text).toBe(line('kept'))
      } finally {
        await both.close()
        await fresh.close()
      }
    })
  })
})
