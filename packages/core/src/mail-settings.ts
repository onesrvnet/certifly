import { type Database, schema } from '@certifly/db'
import { and, eq, isNull, sql } from 'drizzle-orm'
import { assertStepUp } from './auth/sessions'
import type { Context } from './context'
import { decryptSecret, encryptSecret } from './crypto'
import { ConflictError, ValidationError } from './errors'
import { MailFailure, type MailSource, type SmtpConfig, type SmtpSecurity, sendWithSmtp, verifySmtp } from './mailer'
import { renderMail } from './mail-templates'
import { type Actor, authorize, settingsPolicy } from './policies'
import { setSetting, SMTP_SETTING } from './settings'
import { activeSignOn } from './sign-on'

/** The mail server as it is stored: the password only encrypted. */
interface StoredSmtp extends Omit<SmtpConfig, 'password'> {
  password_enc: string | null
}

/** The mail server as an admin enters it. */
export interface SmtpInput {
  host: string
  port: number
  security: SmtpSecurity
  username?: string | null
  /** Left out: keep the stored password, as long as server and user stay the same. */
  password?: string
  from_name: string
  from_address: string
}

export interface MailSettings {
  /** Where mail is set up: `env` wins over `stored`. `log` writes mails to the server's log (development). */
  source: MailSource
  smtp: (Omit<SmtpConfig, 'password'> & { has_password: boolean }) | null
  /** Active people who have neither a passkey nor a linked identity: without mail they cannot sign in. */
  email_only_users: number
}

async function storedRow(db: Database): Promise<StoredSmtp | null> {
  const [row] = await db.select().from(schema.instanceSettings).where(eq(schema.instanceSettings.key, SMTP_SETTING))
  return (row?.value as StoredSmtp | undefined) ?? null
}

/** The mail server stored in the database with its password, for the mailer. Read on every use, so all processes see a change at once. */
export async function loadStoredSmtp(db: Database, secret_key: string): Promise<SmtpConfig | null> {
  const stored = await storedRow(db)
  if (!stored) return null
  const { password_enc, ...rest } = stored
  if (password_enc === null) return { ...rest, password: null }
  try {
    return { ...rest, password: decryptSecret(secret_key, password_enc) }
  } catch {
    // Encrypted with another SECRET_KEY. Counted as not set up, so other ways to sign in keep working.
    console.error('[mail] the stored password cannot be read with this SECRET_KEY; set up email again')
    return null
  }
}

/** How this instance sends mail, never with the password. Admins only. */
export async function getMailSettings(ctx: Context, actor: Actor): Promise<MailSettings> {
  authorize(settingsPolicy, actor, 'read', undefined)
  const { source, smtp } = await ctx.mailer.describe()
  const [count] = await ctx.db.select({ n: sql<number>`count(*)::int` }).from(schema.users).where(await emailOnly(ctx))
  if (!smtp) return { source, smtp: null, email_only_users: count!.n }
  const { password, ...rest } = smtp
  return { source, smtp: { ...rest, has_password: !!password }, email_only_users: count!.n }
}

/**
 * Store the mail server after signing in to it once, so a typo cannot stop everyone's sign-in
 * codes. Admins only, recently re-authenticated.
 */
export async function updateMailSettings(ctx: Context, actor: Actor, input: SmtpInput): Promise<void> {
  assertMayChange(actor)
  await assertNotFromEnv(ctx)
  const smtp = await complete(ctx, input)
  await verifySmtp(smtp).catch(refused)
  const { password, ...rest } = smtp
  const value: StoredSmtp = { ...rest, password_enc: password === null ? null : encryptSecret(ctx.secret_key, password) }
  await setSetting(ctx, actor, SMTP_SETTING, value)
}

/** Remove the stored mail server. Refused for an admin who could not sign in again without mail. */
export async function deleteMailSettings(ctx: Context, actor: Actor): Promise<void> {
  assertMayChange(actor)
  await assertNotFromEnv(ctx)
  const [self] = await ctx.db.select({ id: schema.users.id }).from(schema.users).where(and(eq(schema.users.id, actor.id), await emailOnly(ctx)))
  if (self) throw new ConflictError('You can only sign in by email. Add a passkey first.', 'mail_needed_to_sign_in')
  await setSetting(ctx, actor, SMTP_SETTING, null)
}

/** Send a test mail to the admin themself, with settings not saved yet or else the current ones. */
export async function sendMailTest(ctx: Context, actor: Actor, input?: SmtpInput): Promise<{ to: string }> {
  assertMayChange(actor)
  if (input) await assertNotFromEnv(ctx)
  const [user] = await ctx.db.select({ email: schema.users.email }).from(schema.users).where(eq(schema.users.id, actor.id))
  const to = user!.email
  const mail = {
    to,
    subject: 'Test mail from certifly',
    ...renderMail({ heading: 'Email works', body: ['certifly can send mail with these settings.'], footer: `Sent by ${ctx.base_url} because an admin asked for a test.` }),
  }
  if (input) {
    await sendWithSmtp(await complete(ctx, input), mail).catch(refused)
  } else {
    if (!(await ctx.mailer.delivers())) throw new ConflictError('Email is not set up', 'mail_not_set_up')
    await ctx.mailer.send(mail).catch(refused)
  }
  return { to }
}

function assertMayChange(actor: Actor) {
  authorize(settingsPolicy, actor, 'update', undefined)
  assertStepUp(actor)
}

async function assertNotFromEnv(ctx: Context) {
  if ((await ctx.mailer.describe()).source === 'env') throw new ConflictError('Email is set in the environment of the server', 'mail_set_in_env')
}

/**
 * Fill in the stored password when none was entered. Only for the same server and user: otherwise
 * pointing the settings at another server would hand it the password.
 */
async function complete(ctx: Context, input: SmtpInput): Promise<SmtpConfig> {
  const username = input.username?.trim() || null
  const base = { host: input.host.trim().toLowerCase(), port: input.port, security: input.security, username, from_name: input.from_name.trim(), from_address: input.from_address.trim() }
  if (!username) return { ...base, password: null }
  if (input.password) return { ...base, password: input.password }
  const stored = await loadStoredSmtp(ctx.db, ctx.secret_key)
  const same = stored?.password && stored.host === base.host && stored.port === base.port && stored.security === base.security && stored.username === username
  if (!same) throw new ValidationError('Enter the password for this mail server', 'mail_password_required')
  return { ...base, password: stored.password }
}

/** Tell the admin why the mail server did not work, with its own answer. */
function refused(error: unknown): never {
  if (error instanceof MailFailure) throw new ValidationError(error.message, error.code, { answer: error.answer })
  throw error
}

/** Active people without a passkey or an identity linked with the provider in use. */
async function emailOnly(ctx: Context) {
  const provider = (await activeSignOn(ctx))?.provider ?? null
  const { users, passkeys, userIdentities } = schema
  return and(
    isNull(users.deleted_at),
    sql`not exists (select 1 from ${passkeys} where ${passkeys.user_id} = ${users.id})`,
    sql`not exists (select 1 from ${userIdentities} where ${userIdentities.user_id} = ${users.id} and ${userIdentities.provider} = ${provider}::text)`,
  )
}
