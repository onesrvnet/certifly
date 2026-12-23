import { setup } from '@nuxt/test-utils/e2e'
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest'
import { Client, query, resetState, serverOptions } from '../helpers'
import { SoftwareAuthenticator } from '../support/authenticator'
import { startSmtpServer } from '../support/smtp'

/** A fresh production instance with a setup token and without mail: what the installer leaves. */
describe('setting up an instance', async () => {
  await setup({ ...serverOptions, env: { NODE_ENV: 'production', MAIL_OUTBOX_DIR: '', SMTP_URL: '', SETUP_TOKEN: 'the-setup-token' } })

  let smtp: Awaited<ReturnType<typeof startSmtpServer>>
  beforeAll(async () => {
    smtp = await startSmtpServer({ name: 'certifly', password: 'correct horse' })
  })
  afterAll(() => smtp.close())
  beforeEach(resetState)

  async function firstAdmin() {
    const client = new Client()
    expect((await client.rpc('setup_accounts.create', { setup_token: 'the-setup-token', email: 'admin@example.com' })).status).toBe(200)
    return client
  }
  async function addPasskey(client: Client) {
    const device = new SoftwareAuthenticator(new URL(process.env.URL!).hostname, process.env.URL!)
    await query()`insert into passkeys (user_id, credential_id, public_key, name)
      select id, ${device.credentialIdBase64url}, ${device.cosePublicKey()}, 'Laptop' from users where email = 'admin@example.com'`
    return client
  }
  const at = async (client: Client) => (await client.rpc('sessions.get')).body.data.setup
  const complete = (client: Client, step: string, skip?: boolean) => client.rpc('setup_steps.update', { step, ...(skip === undefined ? {} : { skip }) })
  const mail = () => ({ host: '127.0.0.1', port: smtp.port, security: 'none', username: 'certifly', password: 'correct horse', from_name: 'certifly', from_address: 'pki@example.com' })

  it('goes from the account to the end, and stays finished', async () => {
    const admin = await firstAdmin()
    expect(await at(admin)).toEqual({ step: 'passkey', can_skip: true })
    expect((await complete(admin, 'passkey')).body.error.code).toBe('setup_passkey_missing')
    await addPasskey(admin)
    expect((await complete(admin, 'passkey')).body.data.setup).toEqual({ step: 'master_key', can_skip: false })
    expect((await complete(admin, 'master_key', true)).body.error.code).toBe('setup_step_required')
    expect((await complete(admin, 'master_key')).body.data.setup).toEqual({ step: 'email', can_skip: true })
    expect((await complete(admin, 'email', true)).body.data.setup).toBeNull()

    expect(await at(admin)).toBeNull()
    expect((await complete(admin, 'email', true)).body.error.code).toBe('setup_finished')
    expect(JSON.stringify((await admin.rpc('events.list', { name: 'setup.finish' })).body.data)).toContain('setup.finish')
  })

  it('does not let someone without a passkey finish before email works', async () => {
    const admin = await firstAdmin()
    await complete(admin, 'passkey', true)
    await complete(admin, 'master_key')
    expect(await at(admin)).toEqual({ step: 'email', can_skip: false })
    expect((await complete(admin, 'email', true)).body.error.code).toBe('setup_email_missing')
    expect((await complete(admin, 'email')).body.error.code).toBe('setup_email_missing')

    expect((await admin.rpc('mail_settings.update', mail())).status).toBe(200)
    expect((await complete(admin, 'email')).body.data.setup).toBeNull()
    // Removing the mail server later does not bring the steps back.
    await addPasskey(admin)
    expect((await admin.rpc('mail_settings.delete')).status).toBe(200)
    expect(await at(admin)).toBeNull()
  })

  it('continues at the same step after coming back with the setup link', async () => {
    const admin = await firstAdmin()
    await complete(admin, 'passkey', true)
    expect(await at(await firstAdmin())).toEqual({ step: 'master_key', can_skip: false })
    // A step finished in another tab is not repeated.
    expect((await complete(admin, 'passkey', true)).body.data.setup.step).toBe('master_key')
  })

  it('gives nobody else an account, also once email works', async () => {
    const admin = await firstAdmin()
    await admin.rpc('mail_settings.update', mail())
    const stranger = new Client()
    expect((await stranger.rpc('setup_accounts.create', { setup_token: 'wrong', email: 'eve@example.com' })).status).toBe(403)
    expect((await stranger.rpc('setup_accounts.create', { setup_token: 'the-setup-token', email: 'eve@example.com' })).status).toBe(403)
    await stranger.rpc('sign_in_codes.create', { email: 'eve@example.com' })
    expect(smtp.mails.join()).not.toContain('eve@example.com')
    expect((await query()`select count(*)::int as n from users`)[0]!.n).toBe(1)
  })

  it('is for the first admin only', async () => {
    expect((await complete(new Client(), 'passkey', true)).status).toBe(401)
    const admin = await firstAdmin()
    const invite = await admin.rpc('invites.create', { email: 'ann@example.com', role: 'admin' })
    const ann = new Client()
    await ann.rpc('invite_acceptances.create', { token: new URL(invite.body.data.link).searchParams.get('token')! })
    expect(await at(ann)).toBeNull()
    expect((await complete(ann, 'passkey', true)).body.error.code).toBe('setup_finished')
    expect(JSON.stringify((await admin.rpc('settings.list')).body)).not.toContain('setup.progress')
  })

  describe('the checklist', () => {
    const states = (body: { data: { items: { key: string; state: string }[] } }) => Object.fromEntries(body.data.items.map((item) => [item.key, item.state]))

    it('ticks off what exists', async () => {
      const admin = await firstAdmin()
      const { body } = await admin.rpc('setup_checklist.get')
      expect(body.data.visible).toBe(true)
      expect(new Set(Object.values(states(body)))).toEqual(new Set(['open']))
      await admin.rpc('invites.create', { email: 'ann@example.com', role: 'viewer' })
      expect(states((await admin.rpc('setup_checklist.get')).body)).toMatchObject({ ca: 'open', invite: 'done', sign_on: 'open' })
    })

    it('lets an admin mark items as not needed, but not the certificates', async () => {
      const admin = await firstAdmin()
      expect(states((await admin.rpc('setup_checklist.update', { skip: 'ssh_gateway' })).body)).toMatchObject({ ssh_gateway: 'skipped', ssh_host: 'skipped', alerts: 'open' })
      expect(states((await admin.rpc('setup_checklist.update', { unskip: 'ssh_host' })).body)).toMatchObject({ ssh_gateway: 'skipped', ssh_host: 'open' })
      expect((await admin.rpc('setup_checklist.update', { skip: 'ca' })).status).toBe(400)
    })

    it('can be hidden and shown again, and is not there on older instances', async () => {
      const admin = await firstAdmin()
      expect((await admin.rpc('setup_checklist.update', { visible: false })).body.data).toEqual({ visible: false, items: [] })
      expect((await admin.rpc('setup_checklist.update', { visible: true })).body.data.items).toHaveLength(7)
      await query()`delete from instance_settings`
      expect((await admin.rpc('setup_checklist.get')).body.data.visible).toBe(false)
    })

    it('is for admins only', async () => {
      const admin = await firstAdmin()
      const invite = await admin.rpc('invites.create', { email: 'ann@example.com', role: 'operator' })
      const ann = new Client()
      await ann.rpc('invite_acceptances.create', { token: new URL(invite.body.data.link).searchParams.get('token')! })
      expect((await ann.rpc('setup_checklist.get')).status).toBe(403)
      expect((await ann.rpc('setup_checklist.update', { visible: false })).status).toBe(403)
    })
  })
})
