import { type Database, schema } from '@certifly/db'
import { isValidDnsName } from '@certifly/pki'
import type { EventRow } from './audit'
import { type CaRow, createCertificateAuthority } from './cas'
import type { Context } from './context'
import { ValidationError } from './errors'
import type { Actor } from './policies'
import { createTemplate, type TemplatePresetId, type TemplateRow } from './templates'

const ROOT_DAYS = 3650
const ISSUING_DAYS = 1825
/** Leaves room for " Issuing CA" in the 64 characters a common name may have (RFC 5280, Appendix A). */
export const MAX_ORGANIZATION = 50

export const QUICK_START_TEMPLATES = ['webserver_tls', 'webserver_acme', 'mtls_server', 'mtls_client', 'device_est'] as const satisfies readonly TemplatePresetId[]
export type QuickStartTemplate = (typeof QUICK_START_TEMPLATES)[number]

const NAMES: Record<QuickStartTemplate, { name: string; slug: string }> = {
  webserver_tls: { name: 'Web server', slug: 'web-server' },
  webserver_acme: { name: 'Web server with ACME', slug: 'web-server-acme' },
  mtls_server: { name: 'Internal service', slug: 'internal-service' },
  mtls_client: { name: 'User or laptop', slug: 'user-or-laptop' },
  device_est: { name: 'Device with EST', slug: 'device-est' },
}

export interface QuickStartInput {
  organization: string
  /** Plain names; the templates allow each one and everything below it. */
  domains: string[]
  templates: QuickStartTemplate[]
}

const slugOf = (name: string) =>
  name
    .normalize('NFKD')
    .replace(/[\u0300-\u036f]/g, '')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '') || 'ca'

/** `wanted`, or the first of `wanted-2`, `wanted-3`, … nobody uses yet. */
function freeSlug(wanted: string, taken: Set<string>): string {
  let slug = wanted
  for (let n = 2; taken.has(slug); n++) slug = `${wanted}-${n}`
  taken.add(slug)
  return slug
}

/**
 * Create a root, an issuing CA below it and templates for the given domains, all or nothing. The
 * CAs carry no name constraints, so domains can be added later in the templates. Permissions and
 * the recent sign-in are checked by the functions that create each part.
 */
export async function quickStartCa(ctx: Context, actor: Actor, input: QuickStartInput): Promise<{ root: CaRow; issuing: CaRow; templates: TemplateRow[] }> {
  const organization = input.organization.trim()
  if (!organization || organization.length > MAX_ORGANIZATION) throw new ValidationError(`The organisation must be 1 to ${MAX_ORGANIZATION} characters`)
  const domains = [...new Set(input.domains.map((domain) => domain.trim().toLowerCase().replace(/\.$/, '')))]
  if (!domains.length || domains.some((domain) => !isValidDnsName(domain))) throw new ValidationError('Enter plain domain names, such as corp.example.com', 'invalid_domain')

  // Each part opens its own transaction, which nests in this one; subscribers hear of the events
  // only once everything is stored.
  const events: EventRow[] = []
  const created = await ctx.db.transaction(async (tx) => {
    const inner: Context = { ...ctx, db: tx as unknown as Database, emit: (event) => void events.push(event) }
    const caSlugs = new Set((await tx.select({ slug: schema.certificateAuthorities.slug }).from(schema.certificateAuthorities)).map((row) => row.slug))
    const templateSlugs = new Set((await tx.select({ slug: schema.templates.slug }).from(schema.templates)).map((row) => row.slug))
    const base = slugOf(organization)
    const ca = (name: string, suffix: string) => ({
      name: `${organization} ${name}`,
      slug: freeSlug(`${base.slice(0, 48)}-${suffix}`, caSlugs),
      subject: [
        { type: 'CN' as const, value: `${organization} ${name}` },
        { type: 'O' as const, value: organization },
      ],
    })
    const root = await createCertificateAuthority(inner, actor, { ...ca('Root CA', 'root'), signing: 'self_signed', path_length: null, validity_days: ROOT_DAYS })
    const issuing = await createCertificateAuthority(inner, actor, { ...ca('Issuing CA', 'issuing'), signing: 'internal', parent_ca_id: root.id, path_length: 0, validity_days: ISSUING_DAYS })
    const templates: TemplateRow[] = []
    for (const preset of new Set(input.templates)) {
      const { name, slug } = NAMES[preset]
      templates.push(
        await createTemplate(inner, actor, { preset, name, slug: freeSlug(slug, templateSlugs), ca_id: issuing.id, allowed_dns: domains.flatMap((domain) => [domain, `**.${domain}`]) }),
      )
    }
    return { root, issuing, templates }
  })
  for (const event of events) ctx.emit(event)
  return created
}
