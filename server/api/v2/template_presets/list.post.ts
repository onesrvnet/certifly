import { z } from 'zod'
import { listTemplatePresets } from '@certifly/core/templates'

/**
 * List template presets
 *
 * The built-in starting points for templates (`webserver_tls`, `webserver_acme`, `mtls_server`,
 * `mtls_client`, `server_client`, `device_est`) with every setting they fill in, as `templates.create` takes them. Every
 * signed-in role may list.
 */
export default defineRpc(z.object({}), async (event) => {
  const { actor } = await requireAuth(event)
  return { data: listTemplatePresets(actor) }
})
