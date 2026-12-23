import { mkdir, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import nodemailer from 'nodemailer'

export interface Mail {
  to: string
  subject: string
  text: string
  html?: string
}

export type SmtpSecurity = 'starttls' | 'tls' | 'none'

export interface SmtpConfig {
  host: string
  port: number
  /** `starttls` insists on encryption after connecting, `tls` encrypts from the start. */
  security: SmtpSecurity
  username: string | null
  password: string | null
  from_name: string
  from_address: string
}

export type MailSource = 'env' | 'stored' | 'log' | 'none'

export interface Mailer {
  /**
   * Whether mails reach their recipient (or a stand-in a developer can read). False in
   * production without a mail server: features that need mail are then switched off or fall back.
   */
  delivers(): Promise<boolean>
  send(mail: Mail): Promise<void>
  /** Where mail is set up, and with which server. Holds the password of a stored server: never return it as is. */
  describe(): Promise<{ source: MailSource; smtp: SmtpConfig | null }>
}

export interface MailerConfig {
  NODE_ENV?: string
  SMTP_URL?: string
  SMTP_FROM?: string
  /** When set, mails are written as JSON files into this directory instead of being sent. */
  MAIL_OUTBOX_DIR?: string
}

const TIMEOUT_MS = 10_000

/** Why a mail server did not take a mail or a sign-in. `answer` is what the server said, if anything. */
export class MailFailure extends Error {
  constructor(
    readonly code: 'mail_sign_in_refused' | 'mail_unreachable' | 'mail_encryption_failed' | 'mail_sender_refused' | 'mail_failed',
    message: string,
    readonly answer: string | null,
  ) {
    super(message)
  }
}

function transportFor(smtp: SmtpConfig) {
  return nodemailer.createTransport({
    host: smtp.host,
    port: smtp.port,
    secure: smtp.security === 'tls',
    requireTLS: smtp.security === 'starttls',
    ignoreTLS: smtp.security === 'none',
    ...(smtp.username ? { auth: { user: smtp.username, pass: smtp.password ?? '' } } : {}),
    connectionTimeout: TIMEOUT_MS,
    greetingTimeout: TIMEOUT_MS,
    socketTimeout: TIMEOUT_MS,
  })
}

/** Connect and sign in to a mail server without sending anything. Throws a `MailFailure`. */
export async function verifySmtp(smtp: SmtpConfig): Promise<void> {
  const transport = transportFor(smtp)
  try {
    await transport.verify()
  } catch (error) {
    throw mailFailure(error)
  } finally {
    transport.close()
  }
}

/** Send one mail through this server. Throws a `MailFailure`. */
export async function sendWithSmtp(smtp: SmtpConfig, mail: Mail): Promise<void> {
  const transport = transportFor(smtp)
  try {
    await transport.sendMail({ from: { name: smtp.from_name, address: smtp.from_address }, ...mail })
  } catch (error) {
    throw mailFailure(error)
  } finally {
    transport.close()
  }
}

function mailFailure(error: unknown): MailFailure {
  const { code = '', response, message = '' } = error as { code?: string; response?: string; message?: string }
  // eslint-disable-next-line no-control-regex
  const answer = (response || message).replace(/[\u0000-\u001f\u007f]+/g, ' ').trim().slice(0, 300) || null
  if (code === 'EAUTH' || code === 'ENOAUTH') return new MailFailure('mail_sign_in_refused', 'The mail server refused the user or password', answer)
  if (code === 'ETLS' || /certificate|ssl|tls/i.test(message)) return new MailFailure('mail_encryption_failed', 'No encrypted connection to the mail server', answer)
  if (['EDNS', 'ECONNECTION', 'ECONNREFUSED', 'ETIMEDOUT', 'ESOCKET', 'ENOTFOUND'].includes(code)) return new MailFailure('mail_unreachable', 'The mail server cannot be reached', answer)
  if (code === 'EENVELOPE') return new MailFailure('mail_sender_refused', 'The mail server refused the sender or recipient', answer)
  return new MailFailure('mail_failed', 'The mail server did not take the mail', answer)
}

/** Server and sender of an `SMTP_URL`, to show them; sending uses the URL itself. */
function describeUrl(url: string, from: string): SmtpConfig | null {
  try {
    const parsed = new URL(url)
    const tls = parsed.protocol === 'smtps:'
    const sender = /^\s*"?([^"<]*?)"?\s*<([^>]+)>\s*$/.exec(from)
    return {
      host: parsed.hostname,
      port: Number(parsed.port) || (tls ? 465 : 587),
      security: tls ? 'tls' : 'starttls',
      username: decodeURIComponent(parsed.username) || null,
      password: parsed.password ? 'set' : null,
      from_name: sender?.[1] ?? '',
      from_address: sender?.[2] ?? from,
    }
  } catch {
    return null
  }
}

/**
 * Create the mailer for the current environment. The first of these that is set sends the mail:
 * an on-disk outbox (tests), `SMTP_URL`, the server an admin stored (`loadStored`). Otherwise
 * mails go to the console during development. In production nothing is sent then, and the log
 * only says that a mail was dropped: its body can hold sign-in codes and invite links.
 */
export function createMailer(config: MailerConfig, loadStored: () => Promise<SmtpConfig | null> = async () => null): Mailer {
  const from = config.SMTP_FROM ?? 'certifly <no-reply@localhost>'

  if (config.MAIL_OUTBOX_DIR) {
    const dir = config.MAIL_OUTBOX_DIR
    return {
      delivers: async () => true,
      describe: async () => ({ source: 'log', smtp: null }),
      async send(mail) {
        await mkdir(dir, { recursive: true })
        const file = `${Date.now()}-${Math.random().toString(36).slice(2)}.json`
        await writeFile(join(dir, file), JSON.stringify({ from, ...mail }))
      },
    }
  }

  if (config.SMTP_URL) {
    const url = config.SMTP_URL
    const transport = nodemailer.createTransport(url)
    return {
      delivers: async () => true,
      describe: async () => ({ source: 'env', smtp: describeUrl(url, from) }),
      async send(mail) {
        try {
          await transport.sendMail({ from, ...mail })
        } catch (error) {
          throw mailFailure(error)
        }
      },
    }
  }

  const production = config.NODE_ENV === 'production'
  return {
    delivers: async () => !production || (await loadStored()) !== null,
    async describe() {
      const smtp = await loadStored()
      return smtp ? { source: 'stored', smtp } : { source: production ? 'none' : 'log', smtp: null }
    },
    async send(mail) {
      const smtp = await loadStored()
      if (smtp) return sendWithSmtp(smtp, mail)
      if (production) console.warn(`[mail] not sent, email is not set up: to=${mail.to}`)
      else console.info(`[mail] to=${mail.to} subject=${JSON.stringify(mail.subject)}\n${mail.text}`)
    },
  }
}
