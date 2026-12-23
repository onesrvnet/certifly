import { z } from 'zod'

/** The identity provider as an admin enters it, shared by the routes that take it. */
export const signOnInput = z.object({
  issuer: z.url({ protocol: /^https$/ }).max(500),
  client_id: z.string().trim().min(1).max(500),
  client_secret: z.string().min(1).max(2000).optional(),
  display_name: z.string().trim().max(50).default('SSO'),
  scopes: z.string().max(500).default('openid profile email'),
  groups_claim: z.string().trim().max(200).nullable().default(null),
  trust_email: z.boolean().default(false),
  join: z.enum(['invited', 'everyone']),
  domains: z.array(z.string().trim().min(1).max(253)).max(50).default([]),
})
