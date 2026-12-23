import { mkdtemp, readdir, readFile, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { createMailer } from '../src/mailer'

const mail = { to: 'ann@example.com', subject: 'Hello', text: 'Body' }

afterEach(() => vi.restoreAllMocks())

describe('createMailer', () => {
  it('writes mails to the outbox directory when one is set', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'certifly-outbox-'))
    try {
      await createMailer({ MAIL_OUTBOX_DIR: dir, SMTP_FROM: 'certifly <ca@example.com>' }).send(mail)
      const files = await readdir(dir)
      expect(files).toHaveLength(1)
      expect(JSON.parse(await readFile(join(dir, files[0]!), 'utf8'))).toEqual({ from: 'certifly <ca@example.com>', ...mail })
    } finally {
      await rm(dir, { recursive: true, force: true })
    }
  })

  it('uses a certifly sender by default', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'certifly-outbox-'))
    try {
      await createMailer({ MAIL_OUTBOX_DIR: dir }).send(mail)
      const [file] = await readdir(dir)
      expect(JSON.parse(await readFile(join(dir, file!), 'utf8')).from).toBe('certifly <no-reply@localhost>')
    } finally {
      await rm(dir, { recursive: true, force: true })
    }
  })

  it('logs whole mails to the console during development when nothing is configured', async () => {
    const info = vi.spyOn(console, 'info').mockImplementation(() => {})
    const mailer = createMailer({ NODE_ENV: 'development' })
    expect(await mailer.delivers()).toBe(true)
    await mailer.send(mail)
    expect(info).toHaveBeenCalledOnce()
    expect(String(info.mock.calls[0]![0])).toContain('ann@example.com')
    expect(String(info.mock.calls[0]![0])).toContain('Body')
  })

  it('sends nothing in production without SMTP, and logs no body', async () => {
    const info = vi.spyOn(console, 'info').mockImplementation(() => {})
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {})
    const mailer = createMailer({ NODE_ENV: 'production' })
    expect(await mailer.delivers()).toBe(false)
    await mailer.send({ ...mail, subject: 'Your sign-in code: 123456', html: '<p>Body</p>' })
    expect(info).not.toHaveBeenCalled()
    const logged = warn.mock.calls.flat().map(String).join(' ')
    expect(logged).toContain('ann@example.com')
    expect(logged).not.toContain('Body')
    expect(logged).not.toContain('123456')
  })

  it('delivers in production when SMTP is configured', async () => {
    expect(await createMailer({ NODE_ENV: 'production', SMTP_URL: 'smtp://localhost:2525' }).delivers()).toBe(true)
  })

  it('uses the stored mail server, unless the environment has one', async () => {
    const stored = async () => ({ host: 'mail.example.com', port: 465, security: 'tls' as const, username: null, password: null, from_name: 'certifly', from_address: 'pki@example.com' })
    const mailer = createMailer({ NODE_ENV: 'production' }, stored)
    expect(await mailer.delivers()).toBe(true)
    expect(await mailer.describe()).toMatchObject({ source: 'stored', smtp: { host: 'mail.example.com' } })

    const fromEnv = createMailer({ NODE_ENV: 'production', SMTP_URL: 'smtp://ann:s%40cret@smtp.example.com', SMTP_FROM: 'certifly <ca@example.com>' }, stored)
    const described = await fromEnv.describe()
    expect(described).toMatchObject({ source: 'env', smtp: { host: 'smtp.example.com', port: 587, username: 'ann', from_name: 'certifly', from_address: 'ca@example.com' } })
    expect(JSON.stringify(described)).not.toContain('s@cret')
  })
})
