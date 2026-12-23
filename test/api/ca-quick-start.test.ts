import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { setup } from '@nuxt/test-utils/e2e'
import { beforeEach, describe, expect, it } from 'vitest'
import { addUser, ageSessions, Client, query, resetState, serverOptions, setupAdmin } from '../helpers'

const hasOpenssl = spawnSync('openssl', ['version']).status === 0

describe('CA quick start', async () => {
  await setup(serverOptions)
  beforeEach(resetState)

  const body = (overrides: object = {}) => ({ organization: 'Exämple GmbH', domains: ['Corp.example.test'], templates: ['webserver_tls', 'webserver_acme', 'mtls_client', 'device_est'], ...overrides })
  const counts = async () => (await query()`select (select count(*)::int from certificate_authorities) as cas, (select count(*)::int from templates) as templates, (select count(*)::int from ca_keys) as keys`)[0]

  it('creates a root, an issuing CA and templates that work', async () => {
    const admin = await setupAdmin()
    const { status, body: answer } = await admin.rpc('ca_quick_starts.create', body())
    expect(status).toBe(200)
    const { root, issuing, templates } = answer.data
    expect([root, issuing].map((ca) => [ca.name, ca.slug])).toEqual([
      ['Exämple GmbH Root CA', 'example-gmbh-root'],
      ['Exämple GmbH Issuing CA', 'example-gmbh-issuing'],
    ])
    expect(templates.map((t: { slug: string }) => t.slug)).toEqual(['web-server', 'web-server-acme', 'user-or-laptop', 'device-est'])
    const detail = (await admin.rpc('certificate_authorities.get', { id: issuing.id })).body.data
    expect(detail).toMatchObject({ status: 'active', max_path_length: 0, name_constraints: null, parent: { id: root.id } })

    const get = async (id: string) => (await admin.rpc('templates.get', { id })).body.data
    expect(await get(templates[0].id)).toMatchObject({ allowed_dns: ['corp.example.test', '**.corp.example.test'], allow_acme: false, allow_est: false })
    expect(await get(templates[1].id)).toMatchObject({ allow_acme: true, allow_server_keygen: false })
    expect(await get(templates[3].id)).toMatchObject({ allow_est: true, extended_key_usages: ['client_auth'] })

    const issue = (name: string) => admin.rpc('certificates.issue', { template_id: templates[0].id, sans: [{ type: 'dns', value: name }], keygen: { algorithm: 'ecdsa-p256', format: 'pem' } })
    const issued = await issue('www.corp.example.test')
    expect(issued.status).toBe(200)
    expect((await issue('www.example.org')).status).toBe(400)

    const events = (await admin.rpc('events.list', {})).body.data.map((e: { name: string }) => e.name)
    expect(events.filter((name: string) => name === 'certificate_authorities.create')).toHaveLength(2)
    expect(events.filter((name: string) => name === 'templates.create')).toHaveLength(4)

    if (hasOpenssl) {
      const dir = mkdtempSync(join(tmpdir(), 'certifly-quick-start-'))
      const chain = await (await new Client().get('/api/pki/ca/example-gmbh-issuing/chain.pem')).text()
      const [issuingPem, rootPem] = chain.split(/(?<=-----END CERTIFICATE-----\n)/)
      writeFileSync(join(dir, 'root.pem'), rootPem!)
      writeFileSync(join(dir, 'issuing.pem'), issuingPem!)
      const verified = spawnSync('openssl', ['verify', '-x509_strict', '-CAfile', 'root.pem', 'issuing.pem'], { cwd: dir, encoding: 'utf8' })
      const text = spawnSync('openssl', ['x509', '-in', 'issuing.pem', '-noout', '-text'], { cwd: dir, encoding: 'utf8' }).stdout
      rmSync(dir, { recursive: true, force: true })
      expect(verified.stdout).toContain('issuing.pem: OK')
      expect(text).not.toContain('Name Constraints')
    }
  })

  it('finds free slugs when it runs again', async () => {
    const admin = await setupAdmin()
    await admin.rpc('ca_quick_starts.create', body())
    const again = await admin.rpc('ca_quick_starts.create', body({ templates: ['webserver_tls'] }))
    expect(again.body.data).toMatchObject({ root: { slug: 'example-gmbh-root-2' }, issuing: { slug: 'example-gmbh-issuing-2' }, templates: [{ slug: 'web-server-2' }] })
  })

  it('leaves nothing behind when a part fails', async () => {
    const admin = await setupAdmin()
    // The templates come last: by then both CAs exist inside the transaction.
    await query()`alter table templates add constraint quick_start_test check (slug <> 'user-or-laptop')`
    try {
      expect((await admin.rpc('ca_quick_starts.create', body())).status).toBe(500)
    } finally {
      await query()`alter table templates drop constraint quick_start_test`
    }
    expect(await counts()).toEqual({ cas: 0, templates: 0, keys: 0 })
    const events = (await admin.rpc('events.list', {})).body.data.map((e: { name: string }) => e.name)
    expect(events).not.toContain('certificate_authorities.create')
  })

  it('refuses domains that are none', async () => {
    const admin = await setupAdmin()
    for (const domain of ['*.example.test', 'https://example.test', 'a b']) {
      expect((await admin.rpc('ca_quick_starts.create', body({ domains: [domain] }))).body.error.code).toBe('invalid_domain')
    }
    expect((await admin.rpc('ca_quick_starts.create', body({ domains: [] }))).status).toBe(400)
  })

  it('is for admins with a fresh session only', async () => {
    const admin = await setupAdmin()
    const operator = await addUser(admin, 'op@example.com', 'operator')
    expect((await new Client().rpc('ca_quick_starts.create', body())).status).toBe(401)
    expect((await operator.rpc('ca_quick_starts.create', body())).status).toBe(403)
    await ageSessions(11)
    expect((await admin.rpc('ca_quick_starts.create', body())).body.error.code).toBe('reauth_required')
    expect(await counts()).toEqual({ cas: 0, templates: 0, keys: 0 })
  })
})
