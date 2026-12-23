import type { Context } from '@certifly/core/context'
import { queueEventAlerts } from '@certifly/core/alerts'
import { loadStoredSmtp } from '@certifly/core/mail-settings'
import { createMailer } from '@certifly/core/mailer'
import { FileRecordingStore } from '@certifly/core/recording-store'
import { db } from 'hub:db'

let context: Context | undefined

/**
 * Process-wide domain context. `db` is NuxtHub's Drizzle client. Its type comes from the
 * schema NuxtHub bundles from packages/db, which structurally equals core's `Database`
 * (Postgres Drizzle over the same tables), so no cast is needed; the typecheck guards that.
 */
export function useContext(): Context {
  if (context) return context
  const config = env()
  context = {
    db,
    // SMTP_URL wins over the mail server an admin set up in the browser.
    mailer: createMailer(config, () => loadStoredSmtp(db, config.SECRET_KEY)),
    base_url: config.URL,
    // Alert rules react to stored (and committed) audit events through a job.
    emit: (event) => queueEventAlerts(context!, event),
    enqueue: enqueueJob,
    secret_key: config.SECRET_KEY,
    setup_token: config.SETUP_TOKEN,
    // The OIDC variables win over a provider an admin set up in the browser. They have always let
    // everyone from the provider join.
    sign_on_env:
      config.OIDC_ISSUER && config.OIDC_CLIENT_ID && config.OIDC_CLIENT_SECRET
        ? {
            issuer: config.OIDC_ISSUER,
            client_id: config.OIDC_CLIENT_ID,
            client_secret: config.OIDC_CLIENT_SECRET,
            display_name: config.OIDC_DISPLAY_NAME,
            scopes: config.OIDC_SCOPES,
            groups_claim: config.OIDC_GROUPS_CLAIM ?? null,
            trust_email: config.OIDC_TRUST_EMAIL,
            join: 'everyone',
            domains: [],
          }
        : null,
    keys: deferredKeyProvider(),
    data_vault: deferredDataVault(),
    recordings: new FileRecordingStore(config.RECORDINGS_DIR),
    pki_base_url: (config.PKI_BASE_URL ?? config.URL).replace(/\/+$/, ''),
    acme: { http01_port: config.ACME_HTTP01_PORT, tlsalpn01_port: config.ACME_TLSALPN01_PORT },
  }
  return context
}
