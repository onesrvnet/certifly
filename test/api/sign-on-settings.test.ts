import { setup } from '@nuxt/test-utils/e2e'
import { afterAll, beforeEach, describe, expect, it } from 'vitest'
import { Client, query, resetState, serverOptions } from '../helpers'
import { SoftwareAuthenticator } from '../support/authenticator'
import { startProvider } from '../support/oidc'

/** A production instance without OIDC variables and mail, where an admin sets up a provider in the browser. */
describe('single sign-on settings', async () => {
  const oidc = await startProvider()
  afterAll(() => oidc.close())
  await setup({ ...serverOptions, env: { NODE_ENV: 'production', MAIL_OUTBOX_DIR: '', SMTP_URL: '', OIDC_ISSUER: '', NODE_EXTRA_CA_CERTS: oidc.cert } })
  beforeEach(async () => {
    await resetState()
    oidc.state.claims = { sub: 'person-1', email: 'admin@example.com', email_verified: true }
    oidc.state.secret = 'secret'
  })

  async function signedIn(role: 'admin' | 'operator') {
    const device = new SoftwareAuthenticator(new URL(process.env.URL!).hostname, process.env.URL!)
    const [user] = await query()`insert into users (email, name, role) values (${`${role}@example.com`}, ${role}, ${role}) returning id`
    await query()`insert into passkeys (user_id, credential_id, public_key, name)
      values (${user!.id}, ${device.credentialIdBase64url}, ${device.cosePublicKey()}, 'Laptop')`
    const client = new Client()
    const options = (await client.rpc('passkey_sign_ins.create')).body.data
    expect((await client.rpc('passkey_sign_ins.verify', { response: device.authenticate(options) })).status).toBe(200)
    return client
  }
  const input = (overrides: object = {}) => ({ issuer: oidc.issuer, client_id: 'certifly', client_secret: 'secret', display_name: 'Acme', join: 'invited', ...overrides })
  const { client_secret: _, ...withoutSecret } = input()
  const get = async (client: Client) => (await client.rpc('sign_on_settings.get')).body.data

  /** Go to the provider and back, and return where that ends. */
  async function through(start: string, client = new Client()) {
    const to = new URL((await client.get(start)).headers.get('location')!, process.env.URL!)
    if (to.origin !== oidc.issuer) return to.pathname + to.search
    return (await client.get(`/auth/oidc/callback?code=c&state=${to.searchParams.get('state')}`)).headers.get('location')!
  }
  async function setUp(client: Client, overrides: object = {}) {
    const { body } = await client.rpc('sign_on_settings.update', input(overrides))
    expect(await through(body.test_url, client)).toBe('/settings/sign-on?test=done')
  }

  it('counts only once the admin has signed in with it', async () => {
    const admin = await signedIn('admin')
    expect(await get(admin)).toMatchObject({ source: 'none', config: null, draft: null, callback_url: `${process.env.URL}/auth/oidc/callback` })
    const entered = await admin.rpc('sign_on_settings.update', input())
    expect(entered.body.data).toMatchObject({ source: 'none', draft: { issuer: oidc.issuer } })
    expect((await new Client().rpc('auth_config.get')).body.data.oidc.enabled).toBe(false)
    expect((await new Client().get('/auth/oidc')).status).toBe(404)

    expect(await through(entered.body.test_url, admin)).toBe('/settings/sign-on?test=done')
    expect(await get(admin)).toMatchObject({ source: 'stored', draft: null, config: { display_name: 'Acme', join: 'invited' } })
    expect((await new Client().rpc('auth_config.get')).body.data.oidc).toEqual({ enabled: true, display_name: 'Acme' })
    const person = new Client()
    expect(await through('/auth/oidc', person)).toBe('/')
    expect((await person.rpc('sessions.get')).body.data.user.email).toBe('admin@example.com')
    // A test can be finished once.
    expect(await through(entered.body.test_url, admin)).toBe('/settings/sign-on?test_error=sign_on_test_expired')
  })

  it('changes nothing when the test fails, and keeps what was entered', async () => {
    const admin = await signedIn('admin')
    await setUp(admin)
    oidc.state.secret = 'changed'
    const wrong = await admin.rpc('sign_on_settings.update', input({ client_secret: 'typo', display_name: 'New' }))
    expect(await through(wrong.body.test_url, admin)).toBe('/settings/sign-on?test_error=sign_on_refused')
    expect(await get(admin)).toMatchObject({ config: { display_name: 'Acme' }, draft: { display_name: 'New' } })

    oidc.state.claims.email_verified = false
    oidc.state.secret = 'secret'
    const unverified = await admin.rpc('sign_on_settings.update', input({ scopes: 'openid email' }))
    expect(await through(unverified.body.test_url, admin)).toBe('/settings/sign-on?test_error=oidc_email')
    expect((await admin.rpc('sign_on_settings.update', input({ issuer: 'https://localhost:1' }))).body.error.code).toBe('sign_on_unreachable')
    expect((await admin.rpc('sign_on_settings.update', input({ issuer: 'http://localhost' }))).status).toBe(400)
  })

  it('stores a new name and who may join without a test', async () => {
    const admin = await signedIn('admin')
    await setUp(admin)
    const renamed = await admin.rpc('sign_on_settings.update', { ...withoutSecret, display_name: 'Office', join: 'everyone', domains: ['@Example.com'] })
    expect(renamed.body).toMatchObject({ test_url: null, data: { config: { display_name: 'Office', join: 'everyone', domains: ['example.com'] } } })
  })

  it('never shows the client secret, and never sends it to another provider', async () => {
    const admin = await signedIn('admin')
    oidc.state.secret = 'very secret value'
    await setUp(admin, { client_secret: 'very secret value' })
    const texts = [await admin.rpc('sign_on_settings.get'), await admin.rpc('settings.list'), await admin.rpc('events.list')].map((answer) => JSON.stringify(answer.body))
    for (const text of [...texts, JSON.stringify(await query()`select value from instance_settings`)]) expect(text).not.toContain('very secret value')
    expect(texts[1]).not.toContain('client_secret')
    expect(texts[2]).toContain('auth.oidc')
    for (const other of [{ issuer: 'https://localhost:1' }, { client_id: 'other' }]) {
      expect((await admin.rpc('sign_on_settings.update', { ...withoutSecret, ...other })).body.error.code).toBe('sign_on_secret_required')
    }
  })

  it('accepts addresses the provider says nothing about only when the admin trusts it', async () => {
    const admin = await signedIn('admin')
    oidc.state.claims = { sub: 'person-1', email: 'admin@example.com' }
    const strict = await admin.rpc('sign_on_settings.update', input())
    expect(await through(strict.body.test_url, admin)).toBe('/settings/sign-on?test_error=oidc_email')
    await setUp(admin, { trust_email: true })
    expect(await through('/auth/oidc')).toBe('/')
    oidc.state.claims.email_verified = false
    expect(await through('/auth/oidc')).toBe('/login?error=oidc_email')
    // Taking the trust back could lock people out, so it has to be tried first.
    expect((await admin.rpc('sign_on_settings.update', input())).body.test_url).toContain('/auth/oidc/test')
  })

  it('lets only invited people join, or everyone, or some domains', async () => {
    const admin = await signedIn('admin')
    await setUp(admin)
    const arrive = (email: string) => {
      oidc.state.claims = { sub: email, email, email_verified: true }
      return through('/auth/oidc')
    }
    expect(await arrive('ann@example.com')).toBe('/login?error=invite_required')
    await admin.rpc('invites.create', { email: 'ann@example.com', role: 'operator' })
    expect(await arrive('ann@example.com')).toBe('/')

    await admin.rpc('sign_on_settings.update', { ...withoutSecret, join: 'everyone', domains: ['example.com'] })
    expect(await arrive('bob@example.com')).toBe('/')
    for (const email of ['eve@evil.test', 'eve@sub.example.com', 'eve@notexample.com']) expect(await arrive(email)).toBe('/login?error=invite_required')
    await admin.rpc('sign_on_settings.update', { ...withoutSecret, join: 'everyone' })
    expect(await arrive('eve@evil.test')).toBe('/')
    expect((await query()`select email, role from users order by email`).map((u) => `${u.email} ${u.role}`)).toEqual(['admin@example.com admin', 'ann@example.com operator', 'bob@example.com viewer', 'eve@evil.test viewer'])
  })

  it('does not match an account by an identity linked with another provider', async () => {
    const admin = await signedIn('admin')
    await setUp(admin)
    await query()`insert into user_identities (user_id, provider, provider_user_id) select id, 'oidc:https://old.example', 'person-9' from users`
    await query()`insert into user_identities (user_id, provider, provider_user_id) select id, 'oidc', 'person-9' from users`
    oidc.state.claims = { sub: 'person-9', email: 'eve@evil.test', email_verified: true }
    expect(await through('/auth/oidc')).toBe('/login?error=invite_required')
  })

  it('can be removed, except by an admin who depends on it', async () => {
    const admin = await signedIn('admin')
    await setUp(admin)
    await query()`insert into users (email, name, role) values ('ann@example.com', 'Ann', 'viewer')`
    expect((await get(admin)).dependent_users).toBe(1)
    const passkeys = await query()`delete from passkeys returning *`
    expect((await admin.rpc('sign_on_settings.delete')).body.error.code).toBe('sign_on_needed_to_sign_in')
    await query()`insert into passkeys ${query()(passkeys)}`
    expect((await admin.rpc('sign_on_settings.delete')).body.data).toMatchObject({ source: 'none', config: null })
    expect((await new Client().get('/auth/oidc')).status).toBe(404)
  })

  it('is for recently confirmed admins only, and a test belongs to the session that started it', async () => {
    const operator = await signedIn('operator')
    for (const [method, body] of [['sign_on_settings.get', {}], ['sign_on_settings.update', input()], ['sign_on_settings.delete', {}]] as const) {
      expect((await operator.rpc(method, body)).status).toBe(403)
    }
    const admin = await signedIn('admin')
    const { test_url } = (await admin.rpc('sign_on_settings.update', input())).body
    expect(await through(test_url)).toContain('/login?redirect=')
    expect((await operator.get(test_url)).headers.get('location')).not.toContain(oidc.issuer)
    expect((await get(admin)).source).toBe('none')
    await query()`update sessions set reauth_at = now() - interval '1 day'`
    for (const [method, body] of [['sign_on_settings.update', input()], ['sign_on_settings.delete', {}]] as const) {
      expect((await admin.rpc(method, body)).body.error.code).toBe('reauth_required')
    }
  })
})
