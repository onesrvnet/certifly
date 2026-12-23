import { setup } from '@nuxt/test-utils/e2e'
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest'
import { Client, query, resetState, serverOptions } from '../helpers'
import { SoftwareAuthenticator } from '../support/authenticator'
import { startSmtpServer } from '../support/smtp'

/** A production instance without SMTP_URL, where an admin sets up mail in the browser. */
describe('mail settings', async () => {
  await setup({ ...serverOptions, env: { NODE_ENV: 'production', MAIL_OUTBOX_DIR: '', SMTP_URL: '' } })

  let smtp: Awaited<ReturnType<typeof startSmtpServer>>
  let other: Awaited<ReturnType<typeof startSmtpServer>>
  beforeAll(async () => {
    smtp = await startSmtpServer({ name: 'certifly', password: 'correct horse' })
    other = await startSmtpServer({ name: 'certifly', password: 'correct horse' })
  })
  afterAll(async () => {
    await smtp.close()
    await other.close()
  })
  beforeEach(async () => {
    await resetState()
    for (const server of [smtp, other]) server.mails.length = server.sign_ins.length = 0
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
  const input = (port = smtp.port) => ({ host: '127.0.0.1', port, security: 'none', username: 'certifly', password: 'correct horse', from_name: 'certifly', from_address: 'pki@example.com' })
  const withoutPassword = { host: '127.0.0.1', security: 'none', username: 'certifly', from_name: 'PKI', from_address: 'pki@example.com' }

  it('stores a working mail server, and sign-in codes go through it at once', async () => {
    const admin = await signedIn('admin')
    expect((await admin.rpc('mail_settings.get')).body.data).toMatchObject({ source: 'none', smtp: null, email_only_users: 0 })
    expect((await new Client().rpc('auth_config.get')).body.data.email_enabled).toBe(false)

    const saved = await admin.rpc('mail_settings.update', input())
    expect(saved.status).toBe(200)
    expect(saved.body.data).toMatchObject({ source: 'stored', smtp: { host: '127.0.0.1', username: 'certifly', has_password: true } })

    expect((await new Client().rpc('auth_config.get')).body.data.email_enabled).toBe(true)
    expect((await new Client().rpc('sign_in_codes.create', { email: 'admin@example.com' })).status).toBe(200)
    expect(smtp.mails).toHaveLength(1)
    expect(smtp.mails[0]).toContain('From: certifly <pki@example.com>')
  })

  it('never shows the password, neither in answers nor in the database or audit log', async () => {
    const admin = await signedIn('admin')
    await admin.rpc('mail_settings.update', input())
    const answers = [await admin.rpc('mail_settings.get'), await admin.rpc('settings.list'), await admin.rpc('events.list')].map((answer) => JSON.stringify(answer.body))
    const rows = JSON.stringify(await query()`select value from instance_settings`)
    for (const text of [...answers, rows]) expect(text).not.toContain('correct horse')
    expect(answers[1]).not.toContain('password')
    expect(answers[2]).toContain('mail.smtp')
  })

  it('stores nothing when the server refuses the password, and passes on its answer', async () => {
    const admin = await signedIn('admin')
    const refused = await admin.rpc('mail_settings.update', { ...input(), password: 'wrong' })
    expect(refused.status).toBe(400)
    expect(refused.body.error.code).toBe('mail_sign_in_refused')
    expect(refused.body.error.details.answer).toContain('535 5.7.8')
    expect((await admin.rpc('mail_settings.get')).body.data.source).toBe('none')
  })

  it('says when the server cannot be reached or has no encryption', async () => {
    const admin = await signedIn('admin')
    expect((await admin.rpc('mail_settings.update', input(1))).body.error.code).toBe('mail_unreachable')
    expect((await admin.rpc('mail_settings.update', { ...input(), security: 'starttls' })).body.error.code).toBe('mail_encryption_failed')
    expect(smtp.sign_ins).toEqual([])
  })

  it('keeps the stored password for the same server, and never sends it to another one', async () => {
    const admin = await signedIn('admin')
    await admin.rpc('mail_settings.update', input())
    const renamed = await admin.rpc('mail_settings.update', { ...withoutPassword, port: smtp.port })
    expect(renamed.body.data.smtp).toMatchObject({ from_name: 'PKI', has_password: true })

    for (const [method, body] of [['mail_settings.update', { ...withoutPassword, port: other.port }], ['mail_tests.create', { smtp: { ...withoutPassword, port: other.port } }]] as const) {
      expect((await admin.rpc(method, body)).body.error.code).toBe('mail_password_required')
    }
    expect(other.sign_ins).toEqual([])
  })

  it('sends a test mail to the admin, with settings not saved yet or the stored ones', async () => {
    const admin = await signedIn('admin')
    expect((await admin.rpc('mail_tests.create', {})).body.error.code).toBe('mail_not_set_up')
    expect((await admin.rpc('mail_tests.create', { smtp: input() })).body.data).toEqual({ to: 'admin@example.com' })
    expect((await admin.rpc('mail_settings.get')).body.data.source).toBe('none')
    await admin.rpc('mail_settings.update', input())
    expect((await admin.rpc('mail_tests.create', {})).status).toBe(200)
    expect(smtp.mails).toHaveLength(2)
    expect(smtp.mails[0]).toContain('To: admin@example.com')
  })

  it('counts who depends on mail, and does not let an admin lock themselves out', async () => {
    const admin = await signedIn('admin')
    await query()`insert into users (email, name, role) values ('ann@example.com', 'Ann', 'viewer')`
    await admin.rpc('mail_settings.update', input())
    expect((await admin.rpc('mail_settings.get')).body.data.email_only_users).toBe(1)

    const passkeys = await query()`delete from passkeys returning *`
    expect((await admin.rpc('mail_settings.delete')).body.error.code).toBe('mail_needed_to_sign_in')
    await query()`insert into passkeys ${query()(passkeys)}`
    expect((await admin.rpc('mail_settings.delete')).body.data).toMatchObject({ source: 'none', smtp: null })
  })

  it('is for recently confirmed admins only', async () => {
    const operator = await signedIn('operator')
    for (const [method, body] of [['mail_settings.get', {}], ['mail_settings.update', input()], ['mail_settings.delete', {}], ['mail_tests.create', { smtp: input() }]] as const) {
      expect((await operator.rpc(method, body)).status).toBe(403)
    }
    const admin = await signedIn('admin')
    await query()`update sessions set reauth_at = now() - interval '1 day'`
    for (const [method, body] of [['mail_settings.update', input()], ['mail_settings.delete', {}], ['mail_tests.create', { smtp: input() }]] as const) {
      expect((await admin.rpc(method, body)).body.error.code).toBe('reauth_required')
    }
    expect(smtp.sign_ins).toEqual([])
  })

  it('refuses line breaks in the sender', async () => {
    const admin = await signedIn('admin')
    expect((await admin.rpc('mail_settings.update', { ...input(), from_name: 'x\r\nBcc: eve@example.com' })).status).toBe(400)
  })
})
